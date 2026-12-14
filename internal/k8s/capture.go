package k8s

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"time"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/httpstream"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/remotecommand"
)

const (
	// DefaultDebugImage is the default container image used for ephemeral network capture containers.
	DefaultDebugImage = "nicolaka/netshoot:latest"
	// DefaultInterface is the default network interface inside the pod's network namespace.
	DefaultInterface = "any"
	// DebugContainerPrefix is the Wiremora-dedicated prefix for attached ephemeral debug containers.
	DebugContainerPrefix = "wiremora-cap"
	// DefaultEphemeralWaitTimeout is the maximum duration to wait for an ephemeral debug container to enter Running state.
	DefaultEphemeralWaitTimeout = 180 * time.Second
)

// CaptureOptions configures a live Kubernetes pod packet capture session
// using a Wiremora-managed ephemeral debug container.
type CaptureOptions struct {
	Kubeconfig string `json:"kubeconfig,omitempty"`
	Context    string `json:"context,omitempty"`
	Namespace  string `json:"namespace"`
	Pod        string `json:"pod"`
	Container  string `json:"container,omitempty"`
	Interface  string `json:"interface,omitempty"`
	BPF        string `json:"bpf,omitempty"`
	DebugImage string `json:"debugImage,omitempty"`
	Privileged *bool  `json:"privileged,omitempty"`
}

// Normalized fills defaults and validates CaptureOptions.
func (o CaptureOptions) Normalized() (CaptureOptions, error) {
	out := o
	out.Context = strings.TrimSpace(out.Context)
	out.Namespace = strings.TrimSpace(out.Namespace)
	out.Pod = strings.TrimSpace(out.Pod)
	out.Container = strings.TrimSpace(out.Container)
	out.Interface = strings.TrimSpace(out.Interface)
	out.BPF = strings.TrimSpace(out.BPF)
	out.DebugImage = strings.TrimSpace(out.DebugImage)

	if out.Pod == "" {
		return out, fmt.Errorf("pod name is required")
	}
	if out.Interface == "" {
		out.Interface = DefaultInterface
	}
	if out.DebugImage == "" {
		out.DebugImage = DefaultDebugImage
	}
	return out, nil
}

// WantPrivileged returns whether privileged mode is requested (defaults to true).
func (o CaptureOptions) WantPrivileged() bool {
	if o.Privileged == nil {
		return true
	}
	return *o.Privileged
}

// CaptureProgress reports lifecycle transitions during K8s pod capture startup and streaming.
type CaptureProgress struct {
	Phase          string // "preparing" | "capturing"
	Message        string
	Context        string
	Namespace      string
	Pod            string
	Container      string
	Interface      string
	DebugContainer string
}

// ExecOptions defines parameters for remote exec into a pod container.
type ExecOptions struct {
	Namespace     string
	PodName       string
	ContainerName string
	Command       []string
	Stdin         io.Reader
	Stdout        io.Writer
	Stderr        io.Writer
}

// ExecCommand executes a non-TTY command inside a pod container using WebSocket with SPDY fallback.
func (c *ClientContext) ExecCommand(ctx context.Context, opts ExecOptions) error {
	if c.Config == nil {
		return fmt.Errorf("kubernetes REST config is nil")
	}
	req := c.Clientset.CoreV1().RESTClient().Post().
		Resource("pods").
		Name(opts.PodName).
		Namespace(opts.Namespace).
		SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: opts.ContainerName,
			Command:   opts.Command,
			Stdin:     opts.Stdin != nil,
			Stdout:    opts.Stdout != nil,
			Stderr:    opts.Stderr != nil,
			TTY:       false,
		}, scheme.ParameterCodec)

	spdyExec, err := remotecommand.NewSPDYExecutor(c.Config, "POST", req.URL())
	if err != nil {
		return fmt.Errorf("failed to create SPDY executor: %w", err)
	}

	var executor remotecommand.Executor = spdyExec
	if wsExec, wsErr := remotecommand.NewWebSocketExecutor(c.Config, "GET", req.URL().String()); wsErr == nil {
		if fbExec, fbErr := remotecommand.NewFallbackExecutor(wsExec, spdyExec, func(err error) bool {
			return httpstream.IsUpgradeFailure(err) || httpstream.IsHTTPSProxyError(err)
		}); fbErr == nil {
			executor = fbExec
		}
	}

	err = executor.StreamWithContext(ctx, remotecommand.StreamOptions{
		Stdin:  opts.Stdin,
		Stdout: opts.Stdout,
		Stderr: opts.Stderr,
		Tty:    false,
	})
	if err != nil {
		if ctx.Err() != nil {
			return nil
		}
		errMsg := err.Error()
		if strings.Contains(errMsg, "broken pipe") || strings.Contains(errMsg, "closed pipe") || errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
	return nil
}

// RunCapture validates the target pod/container, attaches or reuses a wiremora-cap-*
// ephemeral debug container, and streams raw PCAP bytes into pcapWriter until ctx is cancelled.
func RunCapture(
	ctx context.Context,
	clientCtx *ClientContext,
	opts CaptureOptions,
	pcapWriter io.Writer,
	onProgress func(CaptureProgress),
) error {
	norm, err := opts.Normalized()
	if err != nil {
		return err
	}

	emit := func(p CaptureProgress) {
		if onProgress == nil {
			return
		}
		p.Context = clientCtx.ContextName
		p.Namespace = clientCtx.Namespace
		p.Pod = norm.Pod
		p.Interface = norm.Interface
		onProgress(p)
	}

	emit(CaptureProgress{
		Phase:   "preparing",
		Message: fmt.Sprintf("Checking pod %s/%s...", clientCtx.Namespace, norm.Pod),
	})

	pod, err := clientCtx.GetRunningPod(ctx, norm.Pod)
	if err != nil {
		return err
	}
	targetContainer, err := ResolveTargetContainer(pod, norm.Container)
	if err != nil {
		return err
	}

	return runEphemeralCapture(ctx, clientCtx, norm, targetContainer, pcapWriter, emit)
}

func buildTcpdumpArgs(iface, bpf string) []string {
	args := []string{"-i", iface, "-U", "-n", "-w", "-"}
	if strings.TrimSpace(bpf) != "" {
		args = append(args, strings.TrimSpace(bpf))
	}
	return args
}

func buildWrappedTcpdumpCmd(iface, bpf string) []string {
	// Duplicate fd 0 onto fd 3 before backgrounding because POSIX non-interactive shells
	// redirect asynchronous subshell stdin to /dev/null unless explicitly redirected.
	// Closing stdin from Wiremora delivers EOF on fd 3, terminating the exact tcpdump PID cleanly.
	const script = `exec 3<&0; tcpdump "$@" </dev/null 3<&- & pid=$!; (read _ <&3; kill -TERM $pid 2>/dev/null) >/dev/null 2>&1 & watcher=$!; wait $pid; rc=$?; kill -9 $watcher 2>/dev/null; exit $rc`
	cmd := []string{"sh", "-c", script, "_"}
	return append(cmd, buildTcpdumpArgs(iface, bpf)...)
}

func runEphemeralCapture(
	ctx context.Context,
	clientCtx *ClientContext,
	opts CaptureOptions,
	targetContainer string,
	pcapWriter io.Writer,
	emit func(CaptureProgress),
) error {
	debugContainer, err := clientCtx.EnsureEphemeralContainer(
		ctx,
		opts.Pod,
		targetContainer,
		opts.DebugImage,
		opts.WantPrivileged(),
		DefaultEphemeralWaitTimeout,
		func(msg string) {
			emit(CaptureProgress{
				Phase:     "preparing",
				Container: targetContainer,
				Message:   msg,
			})
		},
	)
	if err != nil {
		return err
	}

	emit(CaptureProgress{
		Phase:          "capturing",
		Container:      targetContainer,
		DebugContainer: debugContainer,
		Message:        fmt.Sprintf("Streaming packets from %s (%s)", debugContainer, opts.Interface),
	})

	stdinR, stdinW := io.Pipe()
	execCtx, execCancel := context.WithCancel(context.Background())
	defer execCancel()

	// When the capture context is cancelled, close stdin first so the remote shell wrapper
	// sends SIGTERM to tcpdump cleanly, then cancel execCtx after a brief grace window.
	stopWatch := make(chan struct{})
	go func() {
		select {
		case <-ctx.Done():
			_ = stdinW.Close()
			timer := time.NewTimer(1500 * time.Millisecond)
			defer timer.Stop()
			select {
			case <-timer.C:
				execCancel()
			case <-stopWatch:
			}
		case <-stopWatch:
		}
	}()
	defer func() {
		close(stopWatch)
		_ = stdinW.Close()
		_ = stdinR.Close()
	}()

	var stderrBuf cappedBuffer
	err = clientCtx.ExecCommand(execCtx, ExecOptions{
		Namespace:     clientCtx.Namespace,
		PodName:       opts.Pod,
		ContainerName: debugContainer,
		Command:       buildWrappedTcpdumpCmd(opts.Interface, opts.BPF),
		Stdin:         stdinR,
		Stdout:        pcapWriter,
		Stderr:        &stderrBuf,
	})
	if err != nil && ctx.Err() == nil {
		if msg := cleanTcpdumpStderr(stderrBuf.String()); msg != "" {
			return fmt.Errorf("pod capture failed: %s", msg)
		}
		return fmt.Errorf("pod capture failed: %w", err)
	}
	return nil
}

func buildEphemeralSecurityContext(privileged bool) *corev1.SecurityContext {
	sc := &corev1.SecurityContext{
		Capabilities: &corev1.Capabilities{
			Add: []corev1.Capability{"NET_ADMIN", "NET_RAW"},
		},
	}
	if privileged {
		priv := true
		runAsNonRoot := false
		runAsUser := int64(0)
		sc.Privileged = &priv
		sc.RunAsNonRoot = &runAsNonRoot
		sc.RunAsUser = &runAsUser
	}
	return sc
}

func hasPrivilegedRootSecurityContext(sc *corev1.SecurityContext) bool {
	if sc == nil || sc.Privileged == nil || !*sc.Privileged {
		return false
	}
	if sc.RunAsUser == nil || *sc.RunAsUser != 0 {
		return false
	}
	if sc.RunAsNonRoot != nil && *sc.RunAsNonRoot {
		return false
	}
	return true
}

// FindReusableEphemeralContainer looks for an already-running Wiremora ephemeral debug container
// on the pod that matches the requested debug image and privilege setting.
func FindReusableEphemeralContainer(pod *corev1.Pod, debugImage string, requirePrivileged bool) string {
	prefixWithDash := DebugContainerPrefix + "-"
	specByName := make(map[string]corev1.EphemeralContainer, len(pod.Spec.EphemeralContainers))
	for _, ec := range pod.Spec.EphemeralContainers {
		specByName[ec.Name] = ec
	}

	for _, status := range pod.Status.EphemeralContainerStatuses {
		if status.State.Running == nil {
			continue
		}
		if !strings.HasPrefix(status.Name, prefixWithDash) {
			continue
		}
		ec, ok := specByName[status.Name]
		if !ok || ec.Image != debugImage {
			continue
		}
		if requirePrivileged {
			if !hasPrivilegedRootSecurityContext(ec.SecurityContext) {
				continue
			}
		}
		return status.Name
	}
	return ""
}

// EnsureEphemeralContainer reuses a matching running wiremora-cap-* ephemeral container or
// attaches a new one and waits until it reaches the Running state.
func (c *ClientContext) EnsureEphemeralContainer(
	ctx context.Context,
	podName string,
	targetContainer string,
	debugImage string,
	privileged bool,
	waitTimeout time.Duration,
	onStatus func(string),
) (string, error) {
	if strings.TrimSpace(debugImage) == "" {
		debugImage = DefaultDebugImage
	}
	if waitTimeout <= 0 {
		waitTimeout = DefaultEphemeralWaitTimeout
	}
	report := func(msg string) {
		if onStatus != nil {
			onStatus(msg)
		}
	}

	pod, err := c.GetRunningPod(ctx, podName)
	if err != nil {
		return "", err
	}

	if existing := FindReusableEphemeralContainer(pod, debugImage, privileged); existing != "" {
		report(fmt.Sprintf("Reusing running debug container %s", existing))
		return existing, nil
	}
	// If privileged was requested and a non-privileged wiremora container isn't usable,
	// we will attach a new one (and fall back to capability-only if admission rejects privileged).

	debugName := generateDebugContainerName()
	report(fmt.Sprintf("Attaching debug container %s (%s)...", debugName, debugImage))

	attach := func(usePrivileged bool, name string, basePod *corev1.Pod) error {
		podCopy := basePod.DeepCopy()
		sc := buildEphemeralSecurityContext(usePrivileged)
		ec := corev1.EphemeralContainer{
			EphemeralContainerCommon: corev1.EphemeralContainerCommon{
				Name:            name,
				Image:           debugImage,
				ImagePullPolicy: corev1.PullIfNotPresent,
				Command:         []string{"sleep", "86400"},
				Stdin:           true,
				TTY:             false,
				SecurityContext: sc,
			},
			TargetContainerName: targetContainer,
		}
		podCopy.Spec.EphemeralContainers = append(podCopy.Spec.EphemeralContainers, ec)
		_, updateErr := c.Clientset.CoreV1().Pods(c.Namespace).UpdateEphemeralContainers(ctx, podName, podCopy, metav1.UpdateOptions{})
		return updateErr
	}

	if err := attach(privileged, debugName, pod); err != nil {
		// If privileged was blocked by Pod Security Admission / policy webhook, automatically
		// retry once with NET_ADMIN + NET_RAW capabilities only.
		if privileged && isPrivilegedPolicyError(err) {
			if existing := FindReusableEphemeralContainer(pod, debugImage, false); existing != "" {
				report(fmt.Sprintf("Privileged blocked by policy; reusing debug container %s", existing))
				return existing, nil
			}
			freshPod, getErr := c.GetRunningPod(ctx, podName)
			if getErr == nil {
				pod = freshPod
			}
			debugName = generateDebugContainerName()
			report(fmt.Sprintf("Privileged blocked by cluster policy; retrying %s with NET_RAW/NET_ADMIN...", debugName))
			if retryErr := attach(false, debugName, pod); retryErr != nil {
				return "", fmt.Errorf("failed to attach ephemeral container (privileged rejected, capability-only fallback also failed): %w", retryErr)
			}
		} else {
			return "", fmt.Errorf("failed to attach ephemeral container (verify EphemeralContainers support and RBAC): %w", err)
		}
	}

	report(fmt.Sprintf("Waiting for debug container %s to start...", debugName))
	lastReason := ""

	err = wait.PollUntilContextTimeout(ctx, 1*time.Second, waitTimeout, true, func(pollCtx context.Context) (bool, error) {
		currentPod, getErr := c.Clientset.CoreV1().Pods(c.Namespace).Get(pollCtx, podName, metav1.GetOptions{})
		if getErr != nil {
			return false, getErr
		}
		for _, st := range currentPod.Status.EphemeralContainerStatuses {
			if st.Name != debugName {
				continue
			}
			if st.State.Running != nil {
				return true, nil
			}
			if st.State.Waiting != nil {
				reason := st.State.Waiting.Reason
				if reason == "ErrImagePull" || reason == "ImagePullBackOff" || reason == "InvalidImageName" || reason == "CreateContainerConfigError" {
					return false, fmt.Errorf("debug container image error (%s): %s", reason, st.State.Waiting.Message)
				}
				if reason != "" && reason != lastReason {
					lastReason = reason
					report(fmt.Sprintf("Debug container %s: %s...", debugName, reason))
				}
			}
			if st.State.Terminated != nil {
				return false, fmt.Errorf("debug container %s terminated unexpectedly (%s): %s", debugName, st.State.Terminated.Reason, st.State.Terminated.Message)
			}
		}
		return false, nil
	})
	if err != nil {
		return "", fmt.Errorf("waiting for debug container %s: %w", debugName, err)
	}

	return debugName, nil
}

func generateDebugContainerName() string {
	var b [3]byte
	_, _ = rand.Read(b[:])
	return fmt.Sprintf("%s-%s", DebugContainerPrefix, hex.EncodeToString(b[:]))
}

func isPrivilegedPolicyError(err error) bool {
	if err == nil {
		return false
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "privileged") ||
		strings.Contains(msg, "podsecurity") ||
		strings.Contains(msg, "violates podsecurity") ||
		strings.Contains(msg, "securitycontext") ||
		strings.Contains(msg, "runasnonroot") ||
		strings.Contains(msg, "runasuser")
}

func cleanTcpdumpStderr(raw string) string {
	var lines []string
	for _, line := range strings.Split(raw, "\n") {
		l := strings.TrimSpace(line)
		if l == "" {
			continue
		}
		lower := strings.ToLower(l)
		if strings.HasPrefix(lower, "tcpdump: listening on ") ||
			strings.HasPrefix(lower, "tcpdump: data link type ") ||
			strings.HasPrefix(lower, "tcpdump: suppressed") ||
			strings.Contains(lower, "packets captured") ||
			strings.Contains(lower, "packets received by filter") ||
			strings.Contains(lower, "packets dropped by kernel") {
			continue
		}
		lines = append(lines, l)
	}
	return strings.Join(lines, "; ")
}

type cappedBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	const maxBytes = 4096
	if b.buf.Len() < maxBytes {
		rem := maxBytes - b.buf.Len()
		if len(p) > rem {
			b.buf.Write(p[:rem])
		} else {
			b.buf.Write(p)
		}
	}
	return len(p), nil
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}
