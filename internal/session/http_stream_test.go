package session_test

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/premisan/wiremora/internal/dissect"
	"github.com/premisan/wiremora/internal/session"
)

func gzipPayload(t *testing.T, plain string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write([]byte(plain)); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func makeSyntheticHTTPPacket(id int, ts time.Time, srcIP string, srcPort uint16, dstIP string, dstPort uint16, seq uint32, payload []byte, isHTTP bool) *dissect.Packet {
	p := &dissect.Packet{
		ID:            id,
		Timestamp:     ts,
		CaptureLen:    len(payload),
		OriginalLen:   len(payload),
		SrcIP:         srcIP,
		DstIP:         dstIP,
		SrcPort:       srcPort,
		DstPort:       dstPort,
		Transport:     "TCP",
		Protocol:      "TCP",
		Info:          "TCP segment",
		PayloadOffset: 0,
		PayloadLen:    len(payload),
		TCP: &dissect.TCPMeta{
			SrcPort:    srcPort,
			DstPort:    dstPort,
			Seq:        seq,
			Flags:      0x18,
			FlagStr:    "PSH,ACK",
			PayloadLen: len(payload),
		},
		Raw: payload,
	}
	if isHTTP {
		p.Protocol = "HTTP"
		p.HTTP = &dissect.HTTPMeta{IsRequest: srcPort > dstPort}
	}
	return p
}

func TestFollowStreamHTTPGzipAndMultiSegmentReassembly(t *testing.T) {
	baseTS := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	// 1) Single-packet gzipped POST request (keep-alive)
	reqPlain := "{\"event\":\"ping\",\"seq\":1}\n{\"type\":\"metric\",\"value\":42}"
	reqGz := gzipPayload(t, reqPlain)
	var req1 bytes.Buffer
	fmt.Fprintf(&req1, "POST /api/v1/envelope HTTP/1.1\r\nHost: collector.example.test\r\nContent-Encoding: gzip\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", len(reqGz))
	req1.Write(reqGz)

	// 2) Plain 200 OK response
	res1 := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 13\r\n\r\n{\"ok\":\"true\"}")

	// 3) Multi-segment chunked + gzipped response split across 2 TCP packets
	res2Plain := `{"result":"reassembled_chunked_gzip","count":99}`
	res2Gz := gzipPayload(t, res2Plain)
	var chunked bytes.Buffer
	fmt.Fprintf(&chunked, "%x\r\n", len(res2Gz))
	chunked.Write(res2Gz)
	chunked.WriteString("\r\n0\r\n\r\n")

	var res2Full bytes.Buffer
	res2Full.WriteString("HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nTransfer-Encoding: chunked\r\nContent-Type: application/json\r\n\r\n")
	res2Full.Write(chunked.Bytes())
	res2Bytes := res2Full.Bytes()
	splitAt := len(res2Bytes) / 2

	tracker := session.NewTracker()
	p1 := makeSyntheticHTTPPacket(1, baseTS, "10.0.0.10", 51000, "10.0.0.20", 80, 1000, req1.Bytes(), true)
	p2 := makeSyntheticHTTPPacket(2, baseTS.Add(10*time.Millisecond), "10.0.0.20", 80, "10.0.0.10", 51000, 2000, res1, true)
	p3 := makeSyntheticHTTPPacket(3, baseTS.Add(20*time.Millisecond), "10.0.0.20", 80, "10.0.0.10", 51000, 2000+uint32(len(res1)), res2Bytes[:splitAt], true)
	p4 := makeSyntheticHTTPPacket(4, baseTS.Add(25*time.Millisecond), "10.0.0.20", 80, "10.0.0.10", 51000, 2000+uint32(len(res1))+uint32(splitAt), res2Bytes[splitAt:], false)

	pkts := []*dissect.Packet{p1, p2, p3, p4}
	var sess *session.Session
	for _, p := range pkts {
		sess = tracker.Track(p)
	}

	det := session.BuildDetail(sess, pkts, nil, 0, 100, 0, 100)
	if det == nil {
		t.Fatalf("expected non-nil SessionDetail")
	}
	if len(det.Chunks) != 3 {
		t.Fatalf("expected 3 reassembled HTTP chunks, got %d", len(det.Chunks))
	}

	// Chunk 0: single-packet gzip POST
	c0 := det.Chunks[0]
	if !c0.Decoded || c0.Encoding != "gzip" {
		t.Fatalf("chunk 0 expected Decoded=true Encoding=gzip, got Decoded=%v Encoding=%q", c0.Decoded, c0.Encoding)
	}
	if !strings.Contains(c0.Text, reqPlain) {
		t.Fatalf("chunk 0 expected decoded plain text %q, got %q", reqPlain, c0.Text)
	}
	if c0.RawText == "" {
		t.Fatalf("chunk 0 expected non-empty RawText")
	}

	// Chunk 1: plain 200 OK
	c1 := det.Chunks[1]
	if c1.Decoded {
		t.Fatalf("chunk 1 expected Decoded=false")
	}
	if !strings.Contains(c1.Text, `{"ok":"true"}`) {
		t.Fatalf("chunk 1 expected plain body, got %q", c1.Text)
	}

	// Chunk 2: multi-segment chunked+gzip 200 OK
	c2 := det.Chunks[2]
	if !c2.Decoded || c2.Encoding != "chunked+gzip" {
		t.Fatalf("chunk 2 expected Decoded=true Encoding=chunked+gzip, got Decoded=%v Encoding=%q", c2.Decoded, c2.Encoding)
	}
	if len(c2.PacketIDs) != 2 || c2.PacketIDs[0] != 3 || c2.PacketIDs[1] != 4 {
		t.Fatalf("chunk 2 expected PacketIDs=[3 4], got %v", c2.PacketIDs)
	}
	if !strings.Contains(c2.Text, res2Plain) {
		t.Fatalf("chunk 2 expected decoded plain text %q, got %q", res2Plain, c2.Text)
	}
}
