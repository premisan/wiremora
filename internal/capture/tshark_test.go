package capture

import (
	"os"
	"os/exec"
	"strings"
	"testing"

	"github.com/premisan/wireremora/internal/pcapio"
)

func TestDeepDissectWithTShark(t *testing.T) {
	st := DetectTShark()
	if !st.Available {
		t.Skip("tshark not installed; skipping deep dissect test")
	}
	demo := pcapio.GenerateTestPackets()
	layers, err := DeepDissectPacket(demo[2]) // DNS query packet
	if err != nil {
		t.Fatalf("DeepDissectPacket failed: %v", err)
	}
	if len(layers) < 4 {
		t.Fatalf("expected >= 4 tshark layers (frame/eth/ip/udp/dns), got %d", len(layers))
	}
}

func TestPCAPNGCommentsReadableByTShark(t *testing.T) {
	st := DetectTShark()
	if !st.Available {
		t.Skip("tshark not installed; skipping pcapng tshark test")
	}
	demo := pcapio.GenerateTestPackets()[:3]
	demo[0].Comment = "[wireremora:mark] DNS timeout check"

	tmp, err := os.CreateTemp("", "wireremora-ng-*.pcapng")
	if err != nil {
		t.Fatalf("create temp file: %v", err)
	}
	defer os.Remove(tmp.Name())

	if err := pcapio.WritePCAPNG(tmp, pcapio.LinkTypeEthernet, demo); err != nil {
		tmp.Close()
		t.Fatalf("WritePCAPNG failed: %v", err)
	}
	tmp.Close()

	out, err := exec.Command(st.Path, "-r", tmp.Name(), "-T", "fields", "-e", "frame.number", "-e", "frame.comment").Output()
	if err != nil {
		t.Fatalf("tshark read pcapng failed: %v", err)
	}
	if !strings.Contains(string(out), "[wireremora:mark] DNS timeout check") {
		t.Fatalf("expected tshark to read frame.comment, got: %q", string(out))
	}
}
