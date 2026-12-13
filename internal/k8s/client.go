package k8s

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	corev1 "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	clientcmdapi "k8s.io/client-go/tools/clientcmd/api"
)

const (
	listNamespacesTimeout = 8 * time.Second
	listPodsTimeout       = 10 * time.Second
)

// ContextInfo describes a kubeconfig context selectable in the UI.
type ContextInfo struct {
	Name      string `json:"name"`
	Cluster   string `json:"cluster"`
	User      string `json:"user,omitempty"`
	Namespace string `json:"namespace"`
	Server    string `json:"server,omitempty"`
	Current   bool   `json:"current"`
}

// ContextsResult is returned by ListContexts.
type ContextsResult struct {
	Available      bool          `json:"available"`
	CurrentContext string        `json:"currentContext,omitempty"`
	Kubeconfig     string        `json:"kubeconfig,omitempty"`
	Contexts       []ContextInfo `json:"contexts"`
	Error          string        `json:"error,omitempty"`
}

// NamespaceInfo describes a Kubernetes namespace.
type NamespaceInfo struct {
	Name   string `json:"name"`
	Status string `json:"status,omitempty"`
}

// NamespacesResult is returned by ListNamespaces.
type NamespacesResult struct {
	Context          string          `json:"context"`
	DefaultNamespace string          `json:"defaultNamespace"`
	Namespaces       []NamespaceInfo `json:"namespaces"`
	Forbidden        bool            `json:"forbidden,omitempty"`
	Error            string          `json:"error,omitempty"`
}

// ContainerInfo describes a container inside a pod.
type ContainerInfo struct {
	Name  string `json:"name"`
	Image string `json:"image,omitempty"`
	Ready bool   `json:"ready"`
	State string `json:"state,omitempty"`
}

// PodInfo summarizes a pod and its containers for the capture selector UI.
type PodInfo struct {
	Name              string          `json:"name"`
	Namespace         string          `json:"namespace"`
	Phase             string          `json:"phase"`
	Ready             string          `json:"ready"`
	PodIP             string          `json:"podIp,omitempty"`
	NodeName          string          `json:"nodeName,omitempty"`
	Containers        []ContainerInfo `json:"containers"`
	HasDebugContainer bool            `json:"hasDebugContainer,omitempty"`
}

// ClientContext encapsulates a Kubernetes clientset, REST config, and resolved context/namespace.
type ClientContext struct {
	Clientset   kubernetes.Interface
	Config      *rest.Config
	ContextName string
	Namespace   string
}

func defaultLoadingRules(kubeconfigPath string) *clientcmd.ClientConfigLoadingRules {
	rules := clientcmd.NewDefaultClientConfigLoadingRules()
	if strings.TrimSpace(kubeconfigPath) != "" {
		rules.ExplicitPath = strings.TrimSpace(kubeconfigPath)
	}
	return rules
}

func summarizeKubeconfigSources(rules *clientcmd.ClientConfigLoadingRules) string {
	if rules.ExplicitPath != "" {
		return rules.ExplicitPath
	}
	var existing []string
	for _, p := range rules.GetLoadingPrecedence() {
		if p == "" {
			continue
		}
		if _, err := os.Stat(p); err == nil {
			existing = append(existing, shortenHomePath(p))
		}
	}
	if len(existing) == 0 {
		return ""
	}
	return strings.Join(existing, ", ")
}

func shortenHomePath(p string) string {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return p
	}
	cleanHome := filepath.Clean(home)
	cleanP := filepath.Clean(p)
	if cleanP == cleanHome {
		return "~"
	}
	if strings.HasPrefix(cleanP, cleanHome+string(os.PathSeparator)) {
		return "~" + cleanP[len(cleanHome):]
	}
	return p
}

// ListContexts parses local kubeconfig files (without making network calls) and returns available contexts.
func ListContexts(kubeconfigPath string) ContextsResult {
	rules := defaultLoadingRules(kubeconfigPath)
	rawCfg, err := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, &clientcmd.ConfigOverrides{}).RawConfig()
	if err != nil {
		return ContextsResult{
			Available:  false,
			Kubeconfig: summarizeKubeconfigSources(rules),
			Contexts:   []ContextInfo{},
			Error:      fmt.Sprintf("failed to load kubeconfig: %v", err),
		}
	}

	return contextsResultFromRawConfig(rawCfg, summarizeKubeconfigSources(rules))
}

func contextsResultFromRawConfig(rawCfg clientcmdapi.Config, kubeconfigSummary string) ContextsResult {
	out := make([]ContextInfo, 0, len(rawCfg.Contexts))
	for name, ctxObj := range rawCfg.Contexts {
		if ctxObj == nil {
			continue
		}
		ns := strings.TrimSpace(ctxObj.Namespace)
		if ns == "" {
			ns = "default"
		}
		var server string
		if cluster := rawCfg.Clusters[ctxObj.Cluster]; cluster != nil {
			server = cluster.Server
		}
		out = append(out, ContextInfo{
			Name:      name,
			Cluster:   ctxObj.Cluster,
			User:      ctxObj.AuthInfo,
			Namespace: ns,
			Server:    server,
			Current:   name == rawCfg.CurrentContext,
		})
	}

	sort.Slice(out, func(i, j int) bool {
		if out[i].Current != out[j].Current {
			return out[i].Current
		}
		return out[i].Name < out[j].Name
	})

	return ContextsResult{
		Available:      len(out) > 0,
		CurrentContext: rawCfg.CurrentContext,
		Kubeconfig:     kubeconfigSummary,
		Contexts:       out,
	}
}

// NewClientContext builds a Kubernetes clientset for the specified kubeconfig context and namespace.
func NewClientContext(kubeconfigPath, contextOverride, namespaceOverride string) (*ClientContext, error) {
	rules := defaultLoadingRules(kubeconfigPath)
	overrides := &clientcmd.ConfigOverrides{}
	if strings.TrimSpace(contextOverride) != "" {
		overrides.CurrentContext = strings.TrimSpace(contextOverride)
	}
	if strings.TrimSpace(namespaceOverride) != "" {
		overrides.Context.Namespace = strings.TrimSpace(namespaceOverride)
	}

	kubeConfig := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(rules, overrides)
	rawCfg, err := kubeConfig.RawConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to load kubeconfig: %w", err)
	}

	resolvedCtx := strings.TrimSpace(contextOverride)
	if resolvedCtx == "" {
		resolvedCtx = rawCfg.CurrentContext
	}
	if resolvedCtx == "" {
		return nil, fmt.Errorf("no Kubernetes context selected and kubeconfig has no current-context")
	}
	if _, ok := rawCfg.Contexts[resolvedCtx]; !ok {
		return nil, fmt.Errorf("Kubernetes context %q not found in kubeconfig", resolvedCtx)
	}

	restConfig, err := kubeConfig.ClientConfig()
	if err != nil {
		return nil, fmt.Errorf("failed to build Kubernetes client config for context %q: %w", resolvedCtx, err)
	}
	// Streaming exec sessions must not be cut off by a short client-wide timeout;
	// individual discovery calls enforce their own per-request context deadlines.
	restConfig.Timeout = 0

	// Prevent kubeconfig exec credential plugins (e.g. aws, gke-gcloud-auth-plugin, kubelogin)
	// from attaching to Wiremora's terminal stdin, which can hijack TTY state or block Ctrl+C.
	if restConfig.ExecProvider != nil {
		restConfig.ExecProvider.StdinUnavailable = true
		restConfig.ExecProvider.StdinUnavailableMessage = "wiremora runs without interactive terminal stdin"
		if restConfig.ExecProvider.InteractiveMode == "" || restConfig.ExecProvider.InteractiveMode == clientcmdapi.IfAvailableExecInteractiveMode {
			restConfig.ExecProvider.InteractiveMode = clientcmdapi.NeverExecInteractiveMode
		}
	}

	namespace := strings.TrimSpace(namespaceOverride)
	if namespace == "" {
		if ctxObj := rawCfg.Contexts[resolvedCtx]; ctxObj != nil && strings.TrimSpace(ctxObj.Namespace) != "" {
			namespace = strings.TrimSpace(ctxObj.Namespace)
		} else {
			namespace = "default"
		}
	}

	clientset, err := kubernetes.NewForConfig(restConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to create Kubernetes clientset: %w", err)
	}

	return &ClientContext{
		Clientset:   clientset,
		Config:      restConfig,
		ContextName: resolvedCtx,
		Namespace:   namespace,
	}, nil
}

// ListNamespaces lists namespaces accessible in the given Kubernetes context.
// If the user lacks cluster-level namespace list RBAC, it returns Forbidden=true along with the default namespace.
func ListNamespaces(ctx context.Context, kubeconfigPath, contextName string) NamespacesResult {
	cc, err := NewClientContext(kubeconfigPath, contextName, "")
	if err != nil {
		return NamespacesResult{
			Context:          contextName,
			DefaultNamespace: "default",
			Namespaces:       []NamespaceInfo{},
			Error:            err.Error(),
		}
	}
	return cc.ListNamespaces(ctx)
}

// ListNamespaces lists namespaces via this ClientContext.
func (c *ClientContext) ListNamespaces(ctx context.Context) NamespacesResult {
	reqCtx, cancel := context.WithTimeout(ctx, listNamespacesTimeout)
	defer cancel()

	list, err := c.Clientset.CoreV1().Namespaces().List(reqCtx, metav1.ListOptions{})
	if err != nil {
		res := NamespacesResult{
			Context:          c.ContextName,
			DefaultNamespace: c.Namespace,
			Namespaces:       []NamespaceInfo{},
			Error:            err.Error(),
		}
		if apierrors.IsForbidden(err) || apierrors.IsUnauthorized(err) {
			res.Forbidden = true
			if c.Namespace != "" {
				res.Namespaces = []NamespaceInfo{{Name: c.Namespace, Status: "ContextDefault"}}
			}
		}
		return res
	}

	out := make([]NamespaceInfo, 0, len(list.Items))
	for _, ns := range list.Items {
		out = append(out, NamespaceInfo{
			Name:   ns.Name,
			Status: string(ns.Status.Phase),
		})
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Name == c.Namespace {
			return true
		}
		if out[j].Name == c.Namespace {
			return false
		}
		return out[i].Name < out[j].Name
	})

	return NamespacesResult{
		Context:          c.ContextName,
		DefaultNamespace: c.Namespace,
		Namespaces:       out,
	}
}

// ListPods returns pods and their containers in the given context and namespace.
func ListPods(ctx context.Context, kubeconfigPath, contextName, namespace string) ([]PodInfo, error) {
	cc, err := NewClientContext(kubeconfigPath, contextName, namespace)
	if err != nil {
		return nil, err
	}
	return cc.ListPods(ctx)
}

// ListPods lists pods in c.Namespace.
func (c *ClientContext) ListPods(ctx context.Context) ([]PodInfo, error) {
	reqCtx, cancel := context.WithTimeout(ctx, listPodsTimeout)
	defer cancel()

	list, err := c.Clientset.CoreV1().Pods(c.Namespace).List(reqCtx, metav1.ListOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to list pods in namespace %q: %w", c.Namespace, err)
	}

	out := make([]PodInfo, 0, len(list.Items))
	for i := range list.Items {
		out = append(out, podToInfo(&list.Items[i]))
	}

	sort.Slice(out, func(i, j int) bool {
		ri := out[i].Phase == string(corev1.PodRunning)
		rj := out[j].Phase == string(corev1.PodRunning)
		if ri != rj {
			return ri
		}
		return out[i].Name < out[j].Name
	})
	return out, nil
}

func podToInfo(pod *corev1.Pod) PodInfo {
	statusByName := make(map[string]corev1.ContainerStatus, len(pod.Status.ContainerStatuses))
	readyCount := 0
	for _, cs := range pod.Status.ContainerStatuses {
		statusByName[cs.Name] = cs
		if cs.Ready {
			readyCount++
		}
	}

	containers := make([]ContainerInfo, 0, len(pod.Spec.Containers))
	for _, c := range pod.Spec.Containers {
		info := ContainerInfo{
			Name:  c.Name,
			Image: c.Image,
		}
		if cs, ok := statusByName[c.Name]; ok {
			info.Ready = cs.Ready
			switch {
			case cs.State.Running != nil:
				info.State = "Running"
			case cs.State.Waiting != nil:
				if cs.State.Waiting.Reason != "" {
					info.State = cs.State.Waiting.Reason
				} else {
					info.State = "Waiting"
				}
			case cs.State.Terminated != nil:
				if cs.State.Terminated.Reason != "" {
					info.State = cs.State.Terminated.Reason
				} else {
					info.State = "Terminated"
				}
			}
		}
		containers = append(containers, info)
	}

	hasDebug := false
	prefixWithDash := DebugContainerPrefix + "-"
	for _, es := range pod.Status.EphemeralContainerStatuses {
		if es.State.Running != nil && strings.HasPrefix(es.Name, prefixWithDash) {
			hasDebug = true
			break
		}
	}

	return PodInfo{
		Name:              pod.Name,
		Namespace:         pod.Namespace,
		Phase:             string(pod.Status.Phase),
		Ready:             fmt.Sprintf("%d/%d", readyCount, len(pod.Spec.Containers)),
		PodIP:             pod.Status.PodIP,
		NodeName:          pod.Spec.NodeName,
		Containers:        containers,
		HasDebugContainer: hasDebug,
	}
}

// GetRunningPod fetches the target pod and ensures it is in Running phase.
func (c *ClientContext) GetRunningPod(ctx context.Context, podName string) (*corev1.Pod, error) {
	pod, err := c.Clientset.CoreV1().Pods(c.Namespace).Get(ctx, podName, metav1.GetOptions{})
	if err != nil {
		return nil, fmt.Errorf("failed to get pod %q in namespace %q: %w", podName, c.Namespace, err)
	}
	if pod.Status.Phase != corev1.PodRunning {
		return nil, fmt.Errorf("pod %q is not running (current phase: %s)", podName, pod.Status.Phase)
	}
	return pod, nil
}

// ResolveTargetContainer verifies the requested container name or falls back to the pod's first container.
func ResolveTargetContainer(pod *corev1.Pod, requested string) (string, error) {
	if len(pod.Spec.Containers) == 0 {
		return "", fmt.Errorf("pod %q has no containers", pod.Name)
	}
	requested = strings.TrimSpace(requested)
	if requested == "" {
		return pod.Spec.Containers[0].Name, nil
	}
	for _, c := range pod.Spec.Containers {
		if c.Name == requested {
			return c.Name, nil
		}
	}
	return "", fmt.Errorf("container %q not found in pod %q", requested, pod.Name)
}
