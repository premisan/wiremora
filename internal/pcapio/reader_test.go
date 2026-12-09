package pcapio

import (
	"bytes"
	"encoding/binary"
	"io"
	"testing"
)

func TestPCAPRoundTripAndDemo(t *testing.T) {
	demo := GenerateTestPackets()
	if len(demo) < 30 {
		t.Fatalf("expected >= 30 demo packets, got %d", len(demo))
	}

	var buf bytes.Buffer
	if err := WritePCAP(&buf, LinkTypeEthernet, demo); err != nil {
		t.Fatalf("WritePCAP failed: %v", err)
	}

	r, err := NewReader(&buf)
	if err != nil {
		t.Fatalf("NewReader failed: %v", err)
	}
	if r.LinkType() != LinkTypeEthernet {
		t.Fatalf("expected LinkTypeEthernet, got %d", r.LinkType())
	}

	var count int
	for {
		p, err := r.NextPacket()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("NextPacket error at %d: %v", count, err)
		}
		if !bytes.Equal(p.Data, demo[count].Data) {
			t.Fatalf("packet %d data mismatch", count)
		}
		count++
	}
	if count != len(demo) {
		t.Fatalf("expected %d packets, read %d", len(demo), count)
	}
}

func TestPCAPNGReader(t *testing.T) {
	// Build a minimal valid PCAPNG buffer (SHB + IDB + EPB)
	var buf bytes.Buffer
	writeBlock := func(blockType uint32, body []byte) {
		pad := (4 - (len(body) % 4)) % 4
		total := uint32(12 + len(body) + pad)
		_ = binary.Write(&buf, binary.LittleEndian, blockType)
		_ = binary.Write(&buf, binary.LittleEndian, total)
		buf.Write(body)
		buf.Write(make([]byte, pad))
		_ = binary.Write(&buf, binary.LittleEndian, total)
	}

	// SHB
	shb := make([]byte, 16)
	binary.LittleEndian.PutUint32(shb[0:4], 0x1a2b3c4d)
	binary.LittleEndian.PutUint16(shb[4:6], 1)
	binary.LittleEndian.PutUint16(shb[6:8], 0)
	binary.LittleEndian.PutUint64(shb[8:16], ^uint64(0))
	writeBlock(ngBlockSHB, shb)

	// IDB (Ethernet)
	idb := make([]byte, 8)
	binary.LittleEndian.PutUint16(idb[0:2], uint16(LinkTypeEthernet))
	binary.LittleEndian.PutUint32(idb[4:8], 65535)
	writeBlock(ngBlockIDB, idb)

	// EPB with one demo packet
	sample := GenerateTestPackets()[0]
	epb := make([]byte, 20+len(sample.Data))
	binary.LittleEndian.PutUint32(epb[0:4], 0)
	ts := uint64(sample.Timestamp.UnixMicro())
	binary.LittleEndian.PutUint32(epb[4:8], uint32(ts>>32))
	binary.LittleEndian.PutUint32(epb[8:12], uint32(ts&0xffffffff))
	binary.LittleEndian.PutUint32(epb[12:16], uint32(len(sample.Data)))
	binary.LittleEndian.PutUint32(epb[16:20], uint32(len(sample.Data)))
	copy(epb[20:], sample.Data)
	writeBlock(ngBlockEPB, epb)

	r, err := NewReader(&buf)
	if err != nil {
		t.Fatalf("NewReader pcapng failed: %v", err)
	}
	pkt, err := r.NextPacket()
	if err != nil {
		t.Fatalf("NextPacket failed: %v", err)
	}
	if !bytes.Equal(pkt.Data, sample.Data) {
		t.Fatalf("pcapng packet payload mismatch")
	}
	if _, err := r.NextPacket(); err != io.EOF {
		t.Fatalf("expected EOF, got %v", err)
	}
}

func TestWritePCAPNGWithCommentsRoundTrip(t *testing.T) {
	demo := GenerateTestPackets()[:5]
	demo[0].Comment = "[wireremora:mark] 타임아웃 시작점"
	demo[2].Comment = "[wireremora:mark]"

	var buf bytes.Buffer
	if err := WritePCAPNG(&buf, LinkTypeEthernet, demo); err != nil {
		t.Fatalf("WritePCAPNG failed: %v", err)
	}

	r, err := NewReader(&buf)
	if err != nil {
		t.Fatalf("NewReader pcapng failed: %v", err)
	}
	var got []*RawPacket
	for {
		p, err := r.NextPacket()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("NextPacket failed: %v", err)
		}
		got = append(got, p)
	}
	if len(got) != len(demo) {
		t.Fatalf("expected %d packets, got %d", len(demo), len(got))
	}
	if got[0].Comment != "[wireremora:mark] 타임아웃 시작점" {
		t.Fatalf("packet 0 comment mismatch: %q", got[0].Comment)
	}
	if got[1].Comment != "" {
		t.Fatalf("packet 1 expected empty comment, got %q", got[1].Comment)
	}
	if got[2].Comment != "[wireremora:mark]" {
		t.Fatalf("packet 2 comment mismatch: %q", got[2].Comment)
	}
}
