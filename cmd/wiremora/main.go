package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"runtime"
	"syscall"
	"time"

	"github.com/premisan/wiremora/internal/nativepicker"
	"github.com/premisan/wiremora/internal/pcapio"
	"github.com/premisan/wiremora/internal/server"
	"github.com/premisan/wiremora/internal/store"
	"github.com/premisan/wiremora/internal/webui"
)

const (
	version     = "0.1.2"
	defaultPort = 19488
)

func init() {
	// Pin main() to OS thread 0 so macOS native AppKit NSOpenPanel runs safely and instantaneously.
	runtime.LockOSThread()
}

func main() {
	var (
		port       int
		host       string
		readFile   string
		iface      string
		bpf        string
		fromStdin  bool
		noOpen     bool
		maxPackets int
		showVer    bool
	)

	flag.IntVar(&port, "p", defaultPort, "HTTP server port")
	flag.IntVar(&port, "port", defaultPort, "HTTP server port")
	flag.StringVar(&host, "host", "127.0.0.1", "HTTP bind host")
	flag.StringVar(&readFile, "r", "", "Read packets from a .pcap/.pcapng file")
	flag.StringVar(&readFile, "read", "", "Read packets from a .pcap/.pcapng file")
	flag.StringVar(&iface, "i", "", "Start live capture on network interface (e.g. en0, lo0)")
	flag.StringVar(&iface, "interface", "", "Start live capture on network interface")
	flag.StringVar(&bpf, "f", "", "BPF capture filter for live capture (e.g. 'tcp port 443')")
	flag.StringVar(&bpf, "bpf", "", "BPF capture filter for live capture")
	flag.BoolVar(&fromStdin, "stdin", false, "Read streaming PCAP/PCAPNG packets from stdin")
	flag.BoolVar(&noOpen, "no-open", false, "Do not automatically open the web browser")
	flag.IntVar(&maxPackets, "max-packets", 2000000, "Maximum packets to index (0 = unlimited)")
	flag.BoolVar(&showVer, "version", false, "Print version and exit")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, `Wiremora v%s — Web-based Real-time Packet & Session Analyzer

Usage:
  wiremora [flags] [capture.pcap | -]

Examples:
  wiremora                         # Start web UI on http://127.0.0.1:%d
  wiremora capture.pcapng          # Open and analyze a saved capture file
  wiremora -i en0 -p 9090          # Live capture on en0, serve UI on port 9090
  tcpdump -U -w - | wiremora -     # Stream live PCAP from stdin

Flags:
`, version, defaultPort)
		flag.PrintDefaults()
	}

	flag.Parse()

	if showVer {
		fmt.Printf("wiremora v%s\n", version)
		return
	}

	// Handle positional file or '-' for stdin
	if flag.NArg() > 0 && readFile == "" && !fromStdin {
		arg := flag.Arg(0)
		if arg == "-" {
			fromStdin = true
		} else {
			readFile = arg
		}
	}

	st := store.New(maxPackets)
	defer st.Close()

	// Load initial source if specified
	switch {
	case readFile != "":
		n, err := st.LoadPCAPFile(readFile)
		if err != nil {
			log.Fatalf("failed to read capture %s: %v", readFile, err)
		}
		log.Printf("Loaded %d packets from %s", n, readFile)

	case fromStdin:
		st.Clear("stdin stream", "stdin")
		go streamStdin(st)

	case iface != "":
		if err := st.StartLive(iface, bpf, true); err != nil {
			log.Printf("Warning: live capture on %s failed to start: %v", iface, err)
		} else {
			log.Printf("Started live capture on interface %s", iface)
		}
	}

	srv := server.New(st, webui.FS())
	addr := fmt.Sprintf("%s:%d", host, port)
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatalf("failed to listen on %s: %v", addr, err)
	}

	baseCtx, baseCancel := context.WithCancel(context.Background())
	defer baseCancel()

	url := fmt.Sprintf("http://%s", ln.Addr().String())
	httpServer := &http.Server{
		Handler:           srv.Handler(),
		ReadHeaderTimeout: 10 * time.Second,
		BaseContext:       func(net.Listener) context.Context { return baseCtx },
	}

	log.Printf("Wiremora v%s listening at %s", version, url)
	if st.Status().TShark.Available {
		log.Printf("Hybrid engine: built-in fast dissector + %s", st.Status().TShark.Version)
	} else {
		log.Printf("Engine: built-in fast dissector (tshark not found; deep dissection disabled)")
	}

	if !noOpen {
		go func() {
			time.Sleep(300 * time.Millisecond)
			openBrowser(url)
		}()
	}

	// Graceful shutdown on SIGINT / SIGTERM while servicing native OS file picker on thread 0.
	// A second Ctrl+C (or exceeding the shutdown watchdog) forces immediate termination.
	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, os.Interrupt, syscall.SIGINT, syscall.SIGTERM)
	stopCh := make(chan struct{})
	go func() {
		<-sigCh
		close(stopCh)
		baseCancel()

		// Force exit on a second interrupt or if graceful cleanup hangs.
		select {
		case <-sigCh:
			log.Printf("Forced shutdown requested.")
			os.Exit(130)
		case <-time.After(4 * time.Second):
			log.Printf("Graceful shutdown timed out; forcing exit.")
			os.Exit(1)
		}
	}()

	go func() {
		if err := httpServer.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Fatalf("http server error: %v", err)
		}
	}()

	nativepicker.RunMainLoop(stopCh)
	log.Printf("Shutting down Wiremora...")
	baseCancel()
	st.StopLive()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	if err := httpServer.Shutdown(ctx); err != nil {
		_ = httpServer.Close()
	}
}

func streamStdin(st *store.Store) {
	reader, err := pcapio.NewReader(os.Stdin)
	if err != nil {
		log.Printf("stdin pcap error: %v", err)
		return
	}
	for {
		raw, err := reader.NextPacket()
		if err != nil {
			if !errors.Is(err, io.EOF) {
				log.Printf("stdin stream stopped: %v", err)
			}
			return
		}
		st.AddRawPacket(raw, true)
	}
}

func openBrowser(url string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "darwin":
		cmd = exec.Command("open", url)
	case "linux":
		cmd = exec.Command("xdg-open", url)
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", url)
	default:
		return
	}
	_ = cmd.Start()
}
