package capture

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os/exec"
	"strings"
	"sync"

	"github.com/premisan/wiremora/internal/k8s"
	"github.com/premisan/wiremora/internal/pcapio"
)

// InterfaceInfo describes a network interface selectable for live capture.
type InterfaceInfo struct {
	Name      string   `json:"name"`
	Addresses []string `json:"addresses,omitempty"`
	Flags     string   `json:"flags"`
	Up        bool     `json:"up"`
	Loopback  bool     `json:"loopback"`
}

// ListInterfaces returns local network interfaces with IP addresses.
func ListInterfaces() ([]InterfaceInfo, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}
	var out []InterfaceInfo
	for _, iface := range ifaces {
		var addrs []string
		if list, err := iface.Addrs(); err == nil {
			for _, a := range list {
				addrs = append(addrs, a.String())
			}
		}
		out = append(out, InterfaceInfo{
			Name:      iface.Name,
			Addresses: addrs,
			Flags:     iface.Flags.String(),
			Up:        iface.Flags&net.FlagUp != 0,
			Loopback:  iface.Flags&net.FlagLoopback != 0,
		})
	}
	return out, nil
}

// K8sTargetStatus describes an active Kubernetes pod capture target.
type K8sTargetStatus struct {
	Context        string `json:"context,omitempty"`
	Namespace      string `json:"namespace,omitempty"`
	Pod            string `json:"pod,omitempty"`
	Container      string `json:"container,omitempty"`
	Interface      string `json:"interface,omitempty"`
	DebugContainer string `json:"debugContainer,omitempty"`
}

// LiveSession manages an active live packet capture (local interface or Kubernetes pod stream).
type LiveSession struct {
	mu        sync.Mutex
	kind      string // "local" | "k8s"
	phase     string // "preparing" | "capturing"
	message   string
	iface     string
	bpf       string
	backend   string
	k8sTarget *K8sTargetStatus
	running   bool
	lastError string
	cancel    context.CancelFunc
	stopExtra func()
	cmd       *exec.Cmd
}

// Status returns the current live capture state.
type Status struct {
	Running   bool             `json:"running"`
	Kind      string           `json:"kind,omitempty"`
	Phase     string           `json:"phase,omitempty"`
	Message   string           `json:"message,omitempty"`
	Interface string           `json:"interface,omitempty"`
	BPF       string           `json:"bpf,omitempty"`
	Backend   string           `json:"backend,omitempty"`
	LastError string           `json:"lastError,omitempty"`
	K8s       *K8sTargetStatus `json:"k8s,omitempty"`
}

// NewLiveSession creates a LiveSession controller.
func NewLiveSession() *LiveSession {
	return &LiveSession{}
}

// Status returns a snapshot of the live capture state.
func (l *LiveSession) Status() Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	var k8sCopy *K8sTargetStatus
	if l.k8sTarget != nil {
		cp := *l.k8sTarget
		k8sCopy = &cp
	}
	return Status{
		Running:   l.running,
		Kind:      l.kind,
		Phase:     l.phase,
		Message:   l.message,
		Interface: l.iface,
		BPF:       l.bpf,
		Backend:   l.backend,
		LastError: l.lastError,
		K8s:       k8sCopy,
	}
}

// Start launches a local live capture subprocess streaming classic PCAP to stdout,
// and delivers each packet to onPacket until stopped or errored.
func (l *LiveSession) Start(iface, bpf string, onPacket func(*pcapio.RawPacket), onDone func(err error)) error {
	l.mu.Lock()
	defer l.mu.Unlock()

	if l.running {
		return fmt.Errorf("live capture already running on %s", l.iface)
	}
	if strings.TrimSpace(iface) == "" {
		return fmt.Errorf("interface name is required")
	}

	bin, args, backendName, err := resolveCaptureCommand(iface, bpf)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithCancel(context.Background())
	cmd := exec.CommandContext(ctx, bin, args...)
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		return err
	}

	if err := cmd.Start(); err != nil {
		cancel()
		return fmt.Errorf("start %s: %w", backendName, err)
	}

	l.kind = "local"
	l.phase = "capturing"
	l.message = ""
	l.iface = iface
	l.bpf = bpf
	l.backend = backendName
	l.k8sTarget = nil
	l.running = true
	l.lastError = ""
	l.cancel = cancel
	l.stopExtra = nil
	l.cmd = cmd

	var errBuf strings.Builder
	var stderrWg sync.WaitGroup
	stderrWg.Add(1)
	go func() {
		defer stderrWg.Done()
		sc := bufio.NewScanner(stderr)
		for sc.Scan() {
			line := sc.Text()
			if errBuf.Len() < 2048 {
				errBuf.WriteString(line)
				errBuf.WriteByte('\n')
			}
		}
	}()

	go func() {
		var runErr error
		reader, rerr := pcapio.NewReader(stdout)
		if rerr != nil {
			runErr = rerr
		} else {
			for {
				pkt, perr := reader.NextPacket()
				if perr != nil {
					if !errors.Is(perr, io.EOF) {
						runErr = perr
					}
					break
				}
				onPacket(pkt)
			}
		}
		_ = cmd.Wait()
		stderrWg.Wait()

		stderrText := strings.TrimSpace(errBuf.String())
		l.mu.Lock()
		wasCancelled := ctx.Err() != nil
		l.running = false
		l.phase = ""
		l.message = ""
		l.cmd = nil
		l.cancel = nil
		l.stopExtra = nil
		if !wasCancelled && (runErr != nil || stderrText != "") {
			if stderrText != "" {
				l.lastError = stderrText
				runErr = fmt.Errorf("%s: %s", backendName, stderrText)
			} else if runErr != nil {
				l.lastError = runErr.Error()
			}
		}
		l.mu.Unlock()

		if onDone != nil {
			onDone(runErr)
		}
	}()

	return nil
}

// StartK8s streams live PCAP packets from a Kubernetes pod (via direct exec or an ephemeral debug container)
// and delivers each parsed packet to onPacket until stopped or errored.
func (l *LiveSession) StartK8s(
	clientCtx *k8s.ClientContext,
	opts k8s.CaptureOptions,
	onPacket func(*pcapio.RawPacket),
	onStatus func(),
	onDone func(err error),
) error {
	norm, err := opts.Normalized()
	if err != nil {
		return err
	}
	if clientCtx == nil {
		return fmt.Errorf("kubernetes client context is required")
	}

	l.mu.Lock()
	if l.running {
		cur := l.iface
		l.mu.Unlock()
		return fmt.Errorf("live capture already running on %s", cur)
	}

	ctx, cancel := context.WithCancel(context.Background())
	pr, pw := io.Pipe()

	label := fmt.Sprintf("%s/%s", clientCtx.Namespace, norm.Pod)
	l.kind = "k8s"
	l.phase = "preparing"
	l.message = fmt.Sprintf("Preparing capture on %s...", label)
	l.iface = label
	l.bpf = norm.BPF
	l.backend = "k8s-ephemeral"
	l.k8sTarget = &K8sTargetStatus{
		Context:   clientCtx.ContextName,
		Namespace: clientCtx.Namespace,
		Pod:       norm.Pod,
		Container: norm.Container,
		Interface: norm.Interface,
	}
	l.running = true
	l.lastError = ""
	l.cancel = cancel
	l.stopExtra = func() {
		_ = pr.Close()
	}
	l.cmd = nil
	l.mu.Unlock()

	var producerErr error
	var producerDone sync.WaitGroup
	producerDone.Add(1)
	go func() {
		defer producerDone.Done()
		err := k8s.RunCapture(ctx, clientCtx, norm, pw, func(prog k8s.CaptureProgress) {
			l.mu.Lock()
			if l.running && l.kind == "k8s" {
				if prog.Phase != "" {
					l.phase = prog.Phase
				}
				if prog.Message != "" {
					l.message = prog.Message
				}
				if l.k8sTarget != nil {
					if prog.Container != "" {
						l.k8sTarget.Container = prog.Container
					}
					if prog.DebugContainer != "" {
						l.k8sTarget.DebugContainer = prog.DebugContainer
					}
				}
			}
			l.mu.Unlock()
			if onStatus != nil {
				onStatus()
			}
		})
		producerErr = err
		if err != nil {
			_ = pw.CloseWithError(err)
		} else {
			_ = pw.Close()
		}
	}()

	go func() {
		var readErr error
		reader, rerr := pcapio.NewReader(pr)
		if rerr != nil {
			readErr = rerr
		} else {
			for {
				pkt, perr := reader.NextPacket()
				if perr != nil {
					if !errors.Is(perr, io.EOF) {
						readErr = perr
					}
					break
				}
				onPacket(pkt)
			}
		}
		_ = pr.Close()
		producerDone.Wait()

		finalErr := producerErr
		if finalErr == nil && readErr != nil && !errors.Is(readErr, io.ErrClosedPipe) {
			finalErr = readErr
		}

		l.mu.Lock()
		wasCancelled := ctx.Err() != nil
		l.running = false
		l.phase = ""
		l.message = ""
		l.cmd = nil
		l.cancel = nil
		l.stopExtra = nil
		if !wasCancelled && finalErr != nil {
			l.lastError = finalErr.Error()
		}
		l.mu.Unlock()

		if onDone != nil {
			onDone(finalErr)
		}
	}()

	return nil
}

// Stop terminates an active live capture.
func (l *LiveSession) Stop() {
	l.mu.Lock()
	cancel := l.cancel
	stopExtra := l.stopExtra
	l.mu.Unlock()
	if cancel != nil {
		cancel()
	}
	if stopExtra != nil {
		stopExtra()
	}
}

func resolveCaptureCommand(iface, bpf string) (string, []string, string, error) {
	// Prefer dumpcap (Wireshark's dedicated privilege-separated capture binary),
	// then tshark, then tcpdump.
	if p, err := exec.LookPath("dumpcap"); err == nil {
		args := []string{"-i", iface, "-P", "-w", "-"}
		if strings.TrimSpace(bpf) != "" {
			args = append(args, "-f", bpf)
		}
		return p, args, "dumpcap", nil
	}
	if st := DetectTShark(); st.Available {
		args := []string{"-i", iface, "-F", "pcap", "-w", "-", "-l"}
		if strings.TrimSpace(bpf) != "" {
			args = append(args, "-f", bpf)
		}
		return st.Path, args, "tshark", nil
	}
	if p, err := exec.LookPath("tcpdump"); err == nil {
		args := []string{"-i", iface, "-U", "-n", "-w", "-"}
		if strings.TrimSpace(bpf) != "" {
			args = append(args, bpf)
		}
		return p, args, "tcpdump", nil
	}
	return "", nil, "", fmt.Errorf("no live capture tool found (need dumpcap, tshark, or tcpdump)")
}
