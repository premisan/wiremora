package k8s

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/kubernetes/fake"
	k8stesting "k8s.io/client-go/testing"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

func TestContextsResultFromRawConfig(t *testing.T) {
	raw := clientcmdapi.Config{
		CurrentContext: "prod-ctx",
		Clusters: map[string]*clientcmdapi.Cluster{
			"prod": {Server: "https://prod.example.com:6443"},
			"dev":  {Server: "https://dev.example.com:6443"},
		},
		Contexts: map[string]*clientcmdapi.Context{
			"dev-ctx":  {Cluster: "dev", AuthInfo: "dev-user", Namespace: ""},
			"prod-ctx": {Cluster: "prod", AuthInfo: "prod-user", Namespace: "payments"},
		},
	}

	res := contextsResultFromRawConfig(raw, "~/.kube/config")
	if !res.Available || len(res.Contexts) != 2 {
		t.Fatalf("expected 2 contexts, got %+v", res)
	}
	if res.Contexts[0].Name != "prod-ctx" || !res.Contexts[0].Current || res.Contexts[0].Namespace != "payments" {
		t.Fatalf("expected current context first with payments ns, got %+v", res.Contexts[0])
	}
	if res.Contexts[1].Name != "dev-ctx" || res.Contexts[1].Namespace != "default" {
		t.Fatalf("expected dev-ctx default namespace, got %+v", res.Contexts[1])
	}
}

func TestListNamespacesForbiddenFallback(t *testing.T) {
	cs := fake.NewSimpleClientset()
	cs.PrependReactor("list", "namespaces", func(action k8stesting.Action) (bool, runtime.Object, error) {
		return true, nil, apierrors.NewForbidden(schema.GroupResource{Resource: "namespaces"}, "", fmt.Errorf("cannot list namespaces"))
	})

	cc := &ClientContext{
		Clientset:   cs,
		ContextName: "restricted-ctx",
		Namespace:   "team-a",
	}

	res := cc.ListNamespaces(context.Background())
	if !res.Forbidden {
		t.Fatalf("expected Forbidden=true, got %+v", res)
	}
	if res.DefaultNamespace != "team-a" || len(res.Namespaces) != 1 || res.Namespaces[0].Name != "team-a" {
		t.Fatalf("expected context default namespace fallback, got %+v", res)
	}
}

func TestListPodsSortingAndDebugFlag(t *testing.T) {
	priv := true
	cs := fake.NewSimpleClientset(
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "pending-pod", Namespace: "default"},
			Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "worker", Image: "busybox"}}},
			Status:     corev1.PodStatus{Phase: corev1.PodPending},
		},
		&corev1.Pod{
			ObjectMeta: metav1.ObjectMeta{Name: "api-pod", Namespace: "default"},
			Spec: corev1.PodSpec{
				NodeName:   "node-1",
				Containers: []corev1.Container{{Name: "app", Image: "nginx"}, {Name: "sidecar", Image: "envoy"}},
				EphemeralContainers: []corev1.EphemeralContainer{
					{
						EphemeralContainerCommon: corev1.EphemeralContainerCommon{
							Name:            "wiremora-cap-abc123",
							Image:           DefaultDebugImage,
							SecurityContext: &corev1.SecurityContext{Privileged: &priv},
						},
					},
				},
			},
			Status: corev1.PodStatus{
				Phase: corev1.PodRunning,
				PodIP: "10.244.0.15",
				ContainerStatuses: []corev1.ContainerStatus{
					{Name: "app", Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
					{Name: "sidecar", Ready: true, State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
				},
				EphemeralContainerStatuses: []corev1.ContainerStatus{
					{Name: "wiremora-cap-abc123", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
				},
			},
		},
	)

	cc := &ClientContext{Clientset: cs, ContextName: "dev", Namespace: "default"}
	pods, err := cc.ListPods(context.Background())
	if err != nil {
		t.Fatalf("ListPods error: %v", err)
	}
	if len(pods) != 2 {
		t.Fatalf("expected 2 pods, got %d", len(pods))
	}
	if pods[0].Name != "api-pod" || !pods[0].HasDebugContainer || pods[0].Ready != "2/2" || len(pods[0].Containers) != 2 {
		t.Fatalf("unexpected first pod: %+v", pods[0])
	}
	if pods[1].Name != "pending-pod" || pods[1].HasDebugContainer {
		t.Fatalf("unexpected second pod: %+v", pods[1])
	}
}

func TestBuildEphemeralSecurityContext(t *testing.T) {
	capOnly := buildEphemeralSecurityContext(false)
	if capOnly == nil {
		t.Fatal("buildEphemeralSecurityContext(false) = nil, want non-nil")
	}
	if capOnly.Privileged != nil {
		t.Fatalf("Privileged = %v, want nil", capOnly.Privileged)
	}
	if capOnly.RunAsNonRoot != nil {
		t.Fatalf("RunAsNonRoot = %v, want nil", capOnly.RunAsNonRoot)
	}
	if capOnly.RunAsUser != nil {
		t.Fatalf("RunAsUser = %v, want nil", capOnly.RunAsUser)
	}
	if capOnly.Capabilities == nil || len(capOnly.Capabilities.Add) != 2 ||
		capOnly.Capabilities.Add[0] != "NET_ADMIN" || capOnly.Capabilities.Add[1] != "NET_RAW" {
		t.Fatalf("Capabilities = %#v, want [NET_ADMIN NET_RAW]", capOnly.Capabilities)
	}

	priv := buildEphemeralSecurityContext(true)
	if priv == nil {
		t.Fatal("buildEphemeralSecurityContext(true) = nil, want non-nil")
	}
	if priv.Privileged == nil || !*priv.Privileged {
		t.Fatalf("Privileged = %v, want true", priv.Privileged)
	}
	if priv.RunAsNonRoot == nil || *priv.RunAsNonRoot {
		t.Fatalf("RunAsNonRoot = %v, want false", priv.RunAsNonRoot)
	}
	if priv.RunAsUser == nil || *priv.RunAsUser != 0 {
		t.Fatalf("RunAsUser = %v, want 0", priv.RunAsUser)
	}
	if priv.Capabilities == nil || len(priv.Capabilities.Add) != 2 ||
		priv.Capabilities.Add[0] != "NET_ADMIN" || priv.Capabilities.Add[1] != "NET_RAW" {
		t.Fatalf("Capabilities = %#v, want [NET_ADMIN NET_RAW]", priv.Capabilities)
	}
}

func TestFindReusableEphemeralContainerUsesWiremoraPrefixOnly(t *testing.T) {
	priv := true
	runAsNonRootFalse := false
	runAsNonRootTrue := true
	rootUID := int64(0)
	nonRootUID := int64(1000)

	pod := &corev1.Pod{
		Spec: corev1.PodSpec{
			EphemeralContainers: []corev1.EphemeralContainer{
				{
					EphemeralContainerCommon: corev1.EphemeralContainerCommon{
						Name:  "kubectl-net-cap-111111",
						Image: DefaultDebugImage,
						SecurityContext: &corev1.SecurityContext{
							Privileged:   &priv,
							RunAsNonRoot: &runAsNonRootFalse,
							RunAsUser:    &rootUID,
						},
					},
				},
				{
					EphemeralContainerCommon: corev1.EphemeralContainerCommon{
						Name:  "wiremora-cap-old111",
						Image: DefaultDebugImage,
						SecurityContext: &corev1.SecurityContext{
							Privileged: &priv,
						},
					},
				},
				{
					EphemeralContainerCommon: corev1.EphemeralContainerCommon{
						Name:  "wiremora-cap-uid222",
						Image: DefaultDebugImage,
						SecurityContext: &corev1.SecurityContext{
							Privileged: &priv,
							RunAsUser:  &nonRootUID,
						},
					},
				},
				{
					EphemeralContainerCommon: corev1.EphemeralContainerCommon{
						Name:  "wiremora-cap-nonroot",
						Image: DefaultDebugImage,
						SecurityContext: &corev1.SecurityContext{
							Privileged:   &priv,
							RunAsNonRoot: &runAsNonRootTrue,
							RunAsUser:    &rootUID,
						},
					},
				},
				{
					EphemeralContainerCommon: corev1.EphemeralContainerCommon{
						Name:  "wiremora-cap-222222",
						Image: DefaultDebugImage,
						SecurityContext: &corev1.SecurityContext{
							Privileged:   &priv,
							RunAsNonRoot: &runAsNonRootFalse,
							RunAsUser:    &rootUID,
						},
					},
				},
			},
		},
		Status: corev1.PodStatus{
			EphemeralContainerStatuses: []corev1.ContainerStatus{
				{Name: "kubectl-net-cap-111111", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
				{Name: "wiremora-cap-old111", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
				{Name: "wiremora-cap-uid222", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
				{Name: "wiremora-cap-nonroot", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
				{Name: "wiremora-cap-222222", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			},
		},
	}

	got := FindReusableEphemeralContainer(pod, DefaultDebugImage, true)
	if got != "wiremora-cap-222222" {
		t.Fatalf("expected wiremora-cap-222222, got %q", got)
	}

	// Non-matching image must not be reused
	if got := FindReusableEphemeralContainer(pod, "custom/netshoot:v1", true); got != "" {
		t.Fatalf("expected no reuse for different image, got %q", got)
	}

	// Pod containing only legacy privileged containers without explicit root must not be reused when privileged is required
	legacyOnlyPod := &corev1.Pod{
		Spec: corev1.PodSpec{
			EphemeralContainers: []corev1.EphemeralContainer{
				{
					EphemeralContainerCommon: corev1.EphemeralContainerCommon{
						Name:            "wiremora-cap-old111",
						Image:           DefaultDebugImage,
						SecurityContext: &corev1.SecurityContext{Privileged: &priv},
					},
				},
				{
					EphemeralContainerCommon: corev1.EphemeralContainerCommon{
						Name:  "wiremora-cap-uid222",
						Image: DefaultDebugImage,
						SecurityContext: &corev1.SecurityContext{
							Privileged: &priv,
							RunAsUser:  &nonRootUID,
						},
					},
				},
			},
		},
		Status: corev1.PodStatus{
			EphemeralContainerStatuses: []corev1.ContainerStatus{
				{Name: "wiremora-cap-old111", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
				{Name: "wiremora-cap-uid222", State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}}},
			},
		},
	}
	if got := FindReusableEphemeralContainer(legacyOnlyPod, DefaultDebugImage, true); got != "" {
		t.Fatalf("expected no reuse for privileged container without explicit root, got %q", got)
	}
	if got := FindReusableEphemeralContainer(legacyOnlyPod, DefaultDebugImage, false); got != "wiremora-cap-old111" {
		t.Fatalf("expected reuse when privileged is not required, got %q", got)
	}
}

func TestEnsureEphemeralContainerPrivilegedFallback(t *testing.T) {
	pod := &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "web-0", Namespace: "prod"},
		Spec:       corev1.PodSpec{Containers: []corev1.Container{{Name: "web", Image: "nginx"}}},
		Status:     corev1.PodStatus{Phase: corev1.PodRunning},
	}

	cs := fake.NewSimpleClientset(pod)
	attempts := 0
	var attachedName string
	var firstSC, secondSC *corev1.SecurityContext
	cs.PrependReactor("update", "pods", func(action k8stesting.Action) (bool, runtime.Object, error) {
		if action.GetSubresource() != "ephemeralcontainers" {
			return false, nil, nil
		}
		attempts++
		upd := action.(k8stesting.UpdateAction).GetObject().(*corev1.Pod)
		last := upd.Spec.EphemeralContainers[len(upd.Spec.EphemeralContainers)-1]
		if attempts == 1 {
			firstSC = last.SecurityContext.DeepCopy()
		} else if attempts == 2 {
			secondSC = last.SecurityContext.DeepCopy()
		}
		if last.SecurityContext != nil && last.SecurityContext.Privileged != nil && *last.SecurityContext.Privileged {
			return true, nil, fmt.Errorf("pods %q is forbidden: violates PodSecurity restricted: privileged container not allowed", pod.Name)
		}
		attachedName = last.Name
		upd.Status.EphemeralContainerStatuses = append(upd.Status.EphemeralContainerStatuses, corev1.ContainerStatus{
			Name:  last.Name,
			State: corev1.ContainerState{Running: &corev1.ContainerStateRunning{}},
		})
		_ = cs.Tracker().Update(corev1.SchemeGroupVersion.WithResource("pods"), upd, "prod")
		return true, upd, nil
	})

	cc := &ClientContext{Clientset: cs, ContextName: "prod", Namespace: "prod"}
	name, err := cc.EnsureEphemeralContainer(context.Background(), "web-0", "web", DefaultDebugImage, true, 5*time.Second, nil)
	if err != nil {
		t.Fatalf("EnsureEphemeralContainer failed: %v", err)
	}
	if attempts != 2 {
		t.Fatalf("expected 2 attempts (privileged rejected -> capability-only fallback), got %d", attempts)
	}
	if !hasPrivilegedRootSecurityContext(firstSC) {
		t.Fatalf("expected first attempt to request privileged root securityContext, got %#v", firstSC)
	}
	if secondSC == nil || secondSC.Privileged != nil || secondSC.RunAsUser != nil || secondSC.RunAsNonRoot != nil {
		t.Fatalf("expected fallback attempt to use capability-only securityContext without privileged/root fields, got %#v", secondSC)
	}
	if !strings.HasPrefix(name, DebugContainerPrefix+"-") || name != attachedName {
		t.Fatalf("expected wiremora-cap-* name %q, got %q", attachedName, name)
	}
}

func TestIsPrivilegedPolicyError(t *testing.T) {
	cases := []struct {
		err  error
		want bool
	}{
		{nil, false},
		{fmt.Errorf("connection refused"), false},
		{fmt.Errorf("privileged container not allowed"), true},
		{fmt.Errorf("violates PodSecurity restricted"), true},
		{fmt.Errorf("runAsNonRoot must not be false"), true},
		{fmt.Errorf("runAsUser=0 is forbidden by policy"), true},
	}
	for _, tc := range cases {
		if got := isPrivilegedPolicyError(tc.err); got != tc.want {
			t.Fatalf("isPrivilegedPolicyError(%v) = %v, want %v", tc.err, got, tc.want)
		}
	}
}

func TestCaptureOptionsNormalized(t *testing.T) {
	if _, err := (CaptureOptions{}).Normalized(); err == nil {
		t.Fatal("expected error when pod is empty")
	}
	opts, err := (CaptureOptions{Pod: "my-pod"}).Normalized()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if opts.Interface != DefaultInterface || opts.DebugImage != DefaultDebugImage || !opts.WantPrivileged() {
		t.Fatalf("unexpected defaults: %+v", opts)
	}
}

func TestWrappedTcpdumpCmdLifecycle(t *testing.T) {
	if _, err := exec.LookPath("sh"); err != nil {
		t.Skip("sh not available")
	}

	tmpDir := t.TempDir()
	fakeTcpdump := filepath.Join(tmpDir, "tcpdump")
	// Fake tcpdump prints a marker line and exits immediately upon receiving SIGTERM.
	script := "#!/bin/sh\necho READY\nsleep 30 &\nspid=$!\ntrap 'kill $spid 2>/dev/null; exit 0' TERM INT\nwait $spid\n"
	if err := os.WriteFile(fakeTcpdump, []byte(script), 0o755); err != nil {
		t.Fatalf("write fake tcpdump: %v", err)
	}

	wrapped := buildWrappedTcpdumpCmd("any", "tcp port 80")
	cmd := exec.Command(wrapped[0], wrapped[1:]...)
	cmd.Env = append(os.Environ(), "PATH="+tmpDir+string(os.PathListSeparator)+os.Getenv("PATH"))

	stdinR, stdinW := io.Pipe()
	cmd.Stdin = stdinR
	var stdout bytes.Buffer
	cmd.Stdout = &stdout
	var stderr bytes.Buffer
	cmd.Stderr = &stderr

	if err := cmd.Start(); err != nil {
		t.Fatalf("start wrapped cmd: %v", err)
	}

	// Wait briefly and confirm tcpdump stayed alive while stdin remained open.
	doneCh := make(chan error, 1)
	go func() { doneCh <- cmd.Wait() }()

	select {
	case err := <-doneCh:
		t.Fatalf("wrapped tcpdump exited prematurely while stdin was open: err=%v stdout=%q stderr=%q", err, stdout.String(), stderr.String())
	case <-time.After(350 * time.Millisecond):
	}

	// Closing stdin must terminate tcpdump cleanly via SIGTERM.
	_ = stdinW.Close()
	select {
	case err := <-doneCh:
		if err != nil {
			t.Fatalf("wrapped tcpdump returned error after stdin EOF: %v (stderr=%q)", err, stderr.String())
		}
	case <-time.After(3 * time.Second):
		_ = cmd.Process.Kill()
		t.Fatal("timed out waiting for wrapped tcpdump to exit after stdin EOF")
	}
	if !strings.Contains(stdout.String(), "READY") {
		t.Fatalf("expected READY marker from fake tcpdump, got %q", stdout.String())
	}

	// Also verify immediate error exit does not hang while stdin stays open.
	failScript := "#!/bin/sh\necho 'bad filter' >&2\nexit 2\n"
	if err := os.WriteFile(fakeTcpdump, []byte(failScript), 0o755); err != nil {
		t.Fatalf("write failing fake tcpdump: %v", err)
	}
	cmd2 := exec.Command(wrapped[0], wrapped[1:]...)
	cmd2.Env = append(os.Environ(), "PATH="+tmpDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	stdinR2, stdinW2, err := os.Pipe()
	if err != nil {
		t.Fatalf("os.Pipe: %v", err)
	}
	defer stdinR2.Close()
	defer stdinW2.Close()
	cmd2.Stdin = stdinR2
	var stderr2 bytes.Buffer
	cmd2.Stderr = &stderr2

	if err := cmd2.Start(); err != nil {
		t.Fatalf("start failing cmd: %v", err)
	}
	doneCh2 := make(chan error, 1)
	go func() { doneCh2 <- cmd2.Wait() }()
	select {
	case err := <-doneCh2:
		if err == nil {
			t.Fatal("expected non-zero exit error for failing tcpdump")
		}
	case <-time.After(3 * time.Second):
		_ = cmd2.Process.Kill()
		t.Fatal("wrapped tcpdump hung after immediate tcpdump failure")
	}
}
