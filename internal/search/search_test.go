package search

import (
	"strings"
	"testing"

	"github.com/premisan/wireremora/internal/dissect"
)

// Regression test for panic in textSnippet when binary packets contain invalid UTF-8 bytes
// (previously bytes.ToLower expanded invalid bytes to 3-byte U+FFFD, overflowing offsets past len(raw)).
func TestCaseInsensitiveSearchOnBinaryPacket(t *testing.T) {
	raw := make([]byte, 1514) // 0x5ea standard Ethernet MTU
	for i := range raw {
		raw[i] = byte(0x80 + (i % 0x7f)) // invalid UTF-8 sequence bytes
	}
	matchPos := 1480
	copy(raw[matchPos:], []byte("AbC"))

	pkt := &dissect.Packet{
		ID:            1,
		Protocol:      "TLS",
		PayloadOffset: 54,
		PayloadLen:    len(raw) - 54,
	}

	hits, err := Execute([]*dissect.Packet{pkt}, Query{
		Pattern:       "abc",
		Mode:          ModeText,
		CaseSensitive: false,
		Scope:         "all",
		ReadRaw: func(packetID int) []byte {
			if packetID == 1 {
				return raw
			}
			return nil
		},
	})
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if len(hits) != 1 {
		t.Fatalf("expected 1 hit, got %d", len(hits))
	}
	if len(hits[0].Spans) != 1 || hits[0].Spans[0].Offset != matchPos || hits[0].Spans[0].Length != 3 {
		t.Fatalf("expected exact span offset=%d len=3, got %+v", matchPos, hits[0].Spans)
	}
	if !strings.Contains(hits[0].Snippet, "AbC") {
		t.Fatalf("expected snippet to contain AbC, got %q", hits[0].Snippet)
	}
}

func TestSnippetOutOfBoundsSafety(t *testing.T) {
	raw := []byte("hello world")
	_ = textSnippet(raw, 9999, 10)
	_ = textSnippet(raw, -50, -3)
	_ = stringSnippet("hello world", 9999, 10)
	_ = stringSnippet("hello world", -50, -3)
	_ = hexSnippet(raw, 9999, 10)
	_ = hexSnippet(raw, -50, -3)
}
