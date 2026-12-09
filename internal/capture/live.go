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

	"github.com/premisan/wireremora/internal/pcapio"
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

// LiveSession manages an active live packet capture subprocess (dumpcap/tshark/tcpdump).
type LiveSession struct {
	mu        sync.Mutex
	iface     string
	bpf       string
	backend   string
	running   bool
	lastError string
	cancel    context.CancelFunc
	cmd       *exec.Cmd
}

// Status returns the current live capture state.
type Status struct {
	Running   bool   `json:"running"`
	Interface string `json:"interface,omitempty"`
	BPF       string `json:"bpf,omitempty"`
	Backend   string `json:"backend,omitempty"`
	LastError string `json:"lastError,omitempty"`
}

// NewLiveSession creates a LiveSession controller.
func NewLiveSession() *LiveSession {
	return &LiveSession{}
}

// Status returns a snapshot of the live capture state.
func (l *LiveSession) Status() Status {
	l.mu.Lock()
	defer l.mu.Unlock()
	return Status{
		Running:   l.running,
		Interface: l.iface,
		BPF:       l.bpf,
		Backend:   l.backend,
		LastError: l.lastError,
	}
}

// Start launches a live capture subprocess streaming classic PCAP to stdout,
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

	l.iface = iface
	l.bpf = bpf
	l.backend = backendName
	l.running = true
	l.lastError = ""
	l.cancel = cancel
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
		l.cmd = nil
		l.cancel = nil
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

// Stop terminates an active live capture.
func (l *LiveSession) Stop() {
	l.mu.Lock()
	cancel := l.cancel
	l.mu.Unlock()
	if cancel != nil {
		cancel()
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
