package dissect

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/premisan/wiremora/internal/pcapio"
)

// Dissect parses a RawPacket across all layers, building the full protocol tree
// (used on-demand when inspecting an individual packet).
func Dissect(id int, raw *pcapio.RawPacket) *Packet {
	return dissectPacket(id, raw, true)
}

// DissectSummary parses a RawPacket for indexing, session tracking, and filtering
// without allocating protocol Layer/Field trees or pinning Raw bytes in memory.
func DissectSummary(id int, raw *pcapio.RawPacket) *Packet {
	p := dissectPacket(id, raw, false)
	p.Raw = nil
	return p
}

func dissectPacket(id int, raw *pcapio.RawPacket, buildTree bool) *Packet {
	p := &Packet{
		ID:          id,
		Timestamp:   raw.Timestamp,
		CaptureLen:  raw.CaptureLen,
		OriginalLen: raw.OriginalLen,
		LinkType:    raw.LinkType,
		Protocol:    "RAW",
		Raw:         raw.Data,
	}

	if buildTree {
		p.Layers = append(p.Layers, Layer{
			Name:    "Frame",
			Summary: fmt.Sprintf("Frame %d: %d bytes on wire, %d bytes captured", id, raw.OriginalLen, raw.CaptureLen),
			Offset:  0,
			Length:  len(raw.Data),
			Fields: []Field{
				{Name: "Frame Number", Value: strconv.Itoa(id), Offset: 0, Length: len(raw.Data)},
				{Name: "Capture Length", Value: fmt.Sprintf("%d bytes", raw.CaptureLen), Offset: 0, Length: len(raw.Data)},
				{Name: "Wire Length", Value: fmt.Sprintf("%d bytes", raw.OriginalLen), Offset: 0, Length: len(raw.Data)},
				{Name: "Link Type", Value: linkTypeName(raw.LinkType), Offset: 0, Length: len(raw.Data)},
			},
		})
	}

	data := raw.Data
	if len(data) == 0 {
		p.Info = "Empty frame"
		return p
	}

	var etherType uint16
	var netOffset int

	switch raw.LinkType {
	case pcapio.LinkTypeEthernet:
		if len(data) < 14 {
			p.Info = "Truncated Ethernet frame"
			return p
		}
		etherType = binary.BigEndian.Uint16(data[12:14])
		netOffset = 14
		if buildTree {
			dstMAC := net.HardwareAddr(data[0:6]).String()
			srcMAC := net.HardwareAddr(data[6:12]).String()
			p.SrcMAC = srcMAC
			p.DstMAC = dstMAC
			ethFields := []Field{
				{Name: "Destination MAC", Value: dstMAC, Offset: 0, Length: 6},
				{Name: "Source MAC", Value: srcMAC, Offset: 6, Length: 6},
				{Name: "EtherType", Value: fmt.Sprintf("0x%04x (%s)", etherType, etherTypeName(etherType)), Offset: 12, Length: 2},
			}
			p.Layers = append(p.Layers, Layer{
				Name:    "Ethernet II",
				Summary: fmt.Sprintf("Src: %s, Dst: %s", srcMAC, dstMAC),
				Offset:  0,
				Length:  14,
				Fields:  ethFields,
			})
		}

		// Handle 802.1Q VLAN tag
		if etherType == 0x8100 && len(data) >= 18 {
			tci := binary.BigEndian.Uint16(data[14:16])
			etherType = binary.BigEndian.Uint16(data[16:18])
			if buildTree {
				p.Layers = append(p.Layers, Layer{
					Name:    "802.1Q VLAN",
					Summary: fmt.Sprintf("VLAN ID: %d, Priority: %d", tci&0x0fff, tci>>13),
					Offset:  14,
					Length:  4,
					Fields: []Field{
						{Name: "VLAN ID", Value: strconv.Itoa(int(tci & 0x0fff)), Offset: 14, Length: 2},
						{Name: "Inner EtherType", Value: fmt.Sprintf("0x%04x", etherType), Offset: 16, Length: 2},
					},
				})
			}
			netOffset = 18
		}

	case pcapio.LinkTypeNull, pcapio.LinkTypeLoop:
		if len(data) < 4 {
			return p
		}
		af := binary.LittleEndian.Uint32(data[0:4])
		if raw.LinkType == pcapio.LinkTypeLoop {
			af = binary.BigEndian.Uint32(data[0:4])
		}
		if buildTree {
			p.Layers = append(p.Layers, Layer{
				Name:    "Null/Loopback",
				Summary: fmt.Sprintf("Family: %d", af),
				Offset:  0,
				Length:  4,
				Fields:  []Field{{Name: "Address Family", Value: strconv.Itoa(int(af)), Offset: 0, Length: 4}},
			})
		}
		netOffset = 4
		switch af {
		case 2:
			etherType = 0x0800
		case 24, 28, 30:
			etherType = 0x86dd
		default:
			if len(data) > 4 && data[4]>>4 == 4 {
				etherType = 0x0800
			} else if len(data) > 4 && data[4]>>4 == 6 {
				etherType = 0x86dd
			}
		}

	case pcapio.LinkTypeRaw:
		netOffset = 0
		if data[0]>>4 == 4 {
			etherType = 0x0800
		} else if data[0]>>4 == 6 {
			etherType = 0x86dd
		}

	case pcapio.LinkTypeLinuxSLL:
		if len(data) < 16 {
			return p
		}
		etherType = binary.BigEndian.Uint16(data[14:16])
		netOffset = 16
		if buildTree {
			p.Layers = append(p.Layers, Layer{
				Name:    "Linux Cooked Capture (SLL)",
				Summary: fmt.Sprintf("Protocol: 0x%04x", etherType),
				Offset:  0,
				Length:  16,
				Fields: []Field{
					{Name: "Protocol", Value: fmt.Sprintf("0x%04x (%s)", etherType, etherTypeName(etherType)), Offset: 14, Length: 2},
				},
			})
		}

	case pcapio.LinkTypeLinuxSLL2:
		if len(data) < 20 {
			return p
		}
		etherType = binary.BigEndian.Uint16(data[0:2])
		netOffset = 20
		if buildTree {
			p.Layers = append(p.Layers, Layer{
				Name:    "Linux Cooked Capture v2 (SLL2)",
				Summary: fmt.Sprintf("Protocol: 0x%04x", etherType),
				Offset:  0,
				Length:  20,
				Fields: []Field{
					{Name: "Protocol", Value: fmt.Sprintf("0x%04x (%s)", etherType, etherTypeName(etherType)), Offset: 0, Length: 2},
				},
			})
		}
	default:
		p.Info = fmt.Sprintf("Unsupported link type %d", raw.LinkType)
		return p
	}

	switch etherType {
	case 0x0806:
		dissectARP(p, data, netOffset, buildTree)
	case 0x0800:
		dissectIPv4(p, data, netOffset, buildTree)
	case 0x86dd:
		dissectIPv6(p, data, netOffset, buildTree)
	default:
		p.Protocol = fmt.Sprintf("ETH(0x%04x)", etherType)
		p.Info = fmt.Sprintf("EtherType 0x%04x (%d bytes)", etherType, len(data)-netOffset)
	}

	return p
}

func dissectARP(p *Packet, data []byte, off int, buildTree bool) {
	if len(data) < off+28 {
		p.Protocol = "ARP"
		p.Info = "Truncated ARP packet"
		return
	}
	b := data[off:]
	op := binary.BigEndian.Uint16(b[6:8])
	sha := net.HardwareAddr(b[8:14]).String()
	spa := net.IP(b[14:18]).String()
	tha := net.HardwareAddr(b[18:24]).String()
	tpa := net.IP(b[24:28]).String()

	p.Protocol = "ARP"
	p.Transport = "ARP"
	p.SrcIP = spa
	p.DstIP = tpa

	opName := fmt.Sprintf("Op %d", op)
	switch op {
	case 1:
		opName = "Request (1)"
		p.Info = fmt.Sprintf("Who has %s? Tell %s", tpa, spa)
		p.SessionPhase = "REQ"
	case 2:
		opName = "Reply (2)"
		p.Info = fmt.Sprintf("%s is at %s", spa, sha)
		p.SessionPhase = "RES"
	default:
		p.Info = fmt.Sprintf("ARP %s %s -> %s", opName, spa, tpa)
	}

	if buildTree {
		p.Layers = append(p.Layers, Layer{
			Name:    "Address Resolution Protocol (ARP)",
			Summary: p.Info,
			Offset:  off,
			Length:  28,
			Fields: []Field{
				{Name: "Opcode", Value: opName, Offset: off + 6, Length: 2},
				{Name: "Sender MAC", Value: sha, Offset: off + 8, Length: 6},
				{Name: "Sender IP", Value: spa, Offset: off + 14, Length: 4},
				{Name: "Target MAC", Value: tha, Offset: off + 18, Length: 6},
				{Name: "Target IP", Value: tpa, Offset: off + 24, Length: 4},
			},
		})
	}
}

func dissectIPv4(p *Packet, data []byte, off int, buildTree bool) {
	if len(data) < off+20 {
		p.Protocol = "IPv4"
		p.Info = "Truncated IPv4 header"
		return
	}
	b := data[off:]
	ihl := int(b[0]&0x0f) * 4
	if ihl < 20 || len(data) < off+ihl {
		p.Protocol = "IPv4"
		p.Info = "Invalid IPv4 header length"
		return
	}
	totalLen := int(binary.BigEndian.Uint16(b[2:4]))
	ipID := binary.BigEndian.Uint16(b[4:6])
	flagsFrag := binary.BigEndian.Uint16(b[6:8])
	ttl := b[8]
	proto := b[9]
	checksum := binary.BigEndian.Uint16(b[10:12])
	srcIP := net.IP(b[12:16]).String()
	dstIP := net.IP(b[16:20]).String()

	p.SrcIP = srcIP
	p.DstIP = dstIP
	p.Protocol = "IPv4"

	end := off + totalLen
	if totalLen == 0 || end > len(data) {
		end = len(data)
	}

	if buildTree {
		p.Layers = append(p.Layers, Layer{
			Name:    "Internet Protocol Version 4 (IPv4)",
			Summary: fmt.Sprintf("Src: %s, Dst: %s, TTL: %d, Proto: %s", srcIP, dstIP, ttl, ipProtoName(proto)),
			Offset:  off,
			Length:  ihl,
			Fields: []Field{
				{Name: "Version", Value: "4", Offset: off, Length: 1},
				{Name: "Header Length", Value: fmt.Sprintf("%d bytes", ihl), Offset: off, Length: 1},
				{Name: "Total Length", Value: strconv.Itoa(totalLen), Offset: off + 2, Length: 2},
				{Name: "Identification", Value: fmt.Sprintf("0x%04x (%d)", ipID, ipID), Offset: off + 4, Length: 2},
				{Name: "Flags / Frag Offset", Value: fmt.Sprintf("0x%04x", flagsFrag), Offset: off + 6, Length: 2},
				{Name: "Time to Live (TTL)", Value: strconv.Itoa(int(ttl)), Offset: off + 8, Length: 1},
				{Name: "Protocol", Value: fmt.Sprintf("%s (%d)", ipProtoName(proto), proto), Offset: off + 9, Length: 1},
				{Name: "Header Checksum", Value: fmt.Sprintf("0x%04x", checksum), Offset: off + 10, Length: 2},
				{Name: "Source IP", Value: srcIP, Offset: off + 12, Length: 4},
				{Name: "Destination IP", Value: dstIP, Offset: off + 16, Length: 4},
			},
		})
	}

	dissectTransport(p, data[:end], off+ihl, proto, buildTree)
}

func dissectIPv6(p *Packet, data []byte, off int, buildTree bool) {
	if len(data) < off+40 {
		p.Protocol = "IPv6"
		p.Info = "Truncated IPv6 header"
		return
	}
	b := data[off:]
	payloadLen := int(binary.BigEndian.Uint16(b[4:6]))
	nextHdr := b[6]
	hopLimit := b[7]
	srcIP := net.IP(b[8:24]).String()
	dstIP := net.IP(b[24:40]).String()

	p.SrcIP = srcIP
	p.DstIP = dstIP
	p.Protocol = "IPv6"

	end := off + 40 + payloadLen
	if payloadLen == 0 || end > len(data) {
		end = len(data)
	}

	if buildTree {
		p.Layers = append(p.Layers, Layer{
			Name:    "Internet Protocol Version 6 (IPv6)",
			Summary: fmt.Sprintf("Src: %s, Dst: %s, Hop Limit: %d", srcIP, dstIP, hopLimit),
			Offset:  off,
			Length:  40,
			Fields: []Field{
				{Name: "Version", Value: "6", Offset: off, Length: 1},
				{Name: "Payload Length", Value: strconv.Itoa(payloadLen), Offset: off + 4, Length: 2},
				{Name: "Next Header", Value: fmt.Sprintf("%s (%d)", ipProtoName(nextHdr), nextHdr), Offset: off + 6, Length: 1},
				{Name: "Hop Limit", Value: strconv.Itoa(int(hopLimit)), Offset: off + 7, Length: 1},
				{Name: "Source IP", Value: srcIP, Offset: off + 8, Length: 16},
				{Name: "Destination IP", Value: dstIP, Offset: off + 24, Length: 16},
			},
		})
	}

	dissectTransport(p, data[:end], off+40, nextHdr, buildTree)
}

func dissectTransport(p *Packet, data []byte, off int, proto byte, buildTree bool) {
	switch proto {
	case 1:
		dissectICMP(p, data, off, false, buildTree)
	case 58:
		dissectICMP(p, data, off, true, buildTree)
	case 6:
		dissectTCP(p, data, off, buildTree)
	case 17:
		dissectUDP(p, data, off, buildTree)
	default:
		p.Transport = ipProtoName(proto)
		p.Protocol = p.Transport
		p.PayloadOffset = off
		p.PayloadLen = max(0, len(data)-off)
		p.Info = fmt.Sprintf("IP Protocol %s (%d bytes)", p.Transport, p.PayloadLen)
	}
}

func dissectICMP(p *Packet, data []byte, off int, v6, buildTree bool) {
	name := "ICMP"
	if v6 {
		name = "ICMPv6"
	}
	p.Transport = name
	p.Protocol = name
	if len(data) < off+4 {
		p.Info = "Truncated " + name
		return
	}
	b := data[off:]
	t := b[0]
	code := b[1]
	csum := binary.BigEndian.Uint16(b[2:4])

	fields := []Field{
		{Name: "Type", Value: fmt.Sprintf("%d (%s)", t, icmpTypeName(t, v6)), Offset: off, Length: 1},
		{Name: "Code", Value: strconv.Itoa(int(code)), Offset: off + 1, Length: 1},
		{Name: "Checksum", Value: fmt.Sprintf("0x%04x", csum), Offset: off + 2, Length: 2},
	}

	info := icmpTypeName(t, v6)
	if len(b) >= 8 && ((!v6 && (t == 8 || t == 0)) || (v6 && (t == 128 || t == 129))) {
		id := binary.BigEndian.Uint16(b[4:6])
		seq := binary.BigEndian.Uint16(b[6:8])
		fields = append(fields,
			Field{Name: "Identifier", Value: fmt.Sprintf("0x%04x (%d)", id, id), Offset: off + 4, Length: 2},
			Field{Name: "Sequence Number", Value: strconv.Itoa(int(seq)), Offset: off + 6, Length: 2},
		)
		info = fmt.Sprintf("%s id=0x%04x seq=%d", info, id, seq)
		if t == 8 || t == 128 {
			p.SessionPhase = "REQ"
		} else {
			p.SessionPhase = "RES"
		}
		p.PayloadOffset = off + 8
		p.PayloadLen = len(data) - (off + 8)
		if p.PayloadLen > 0 {
			p.PayloadText = safeTextPreview(data[p.PayloadOffset:], 256)
		}
	} else {
		p.PayloadOffset = off + 4
		p.PayloadLen = len(data) - (off + 4)
	}

	p.Info = info
	if buildTree {
		p.Layers = append(p.Layers, Layer{
			Name:    name,
			Summary: info,
			Offset:  off,
			Length:  len(data) - off,
			Fields:  fields,
		})
	}
}

func dissectTCP(p *Packet, data []byte, off int, buildTree bool) {
	p.Transport = "TCP"
	p.Protocol = "TCP"
	if len(data) < off+20 {
		p.Info = "Truncated TCP segment"
		return
	}
	b := data[off:]
	srcPort := binary.BigEndian.Uint16(b[0:2])
	dstPort := binary.BigEndian.Uint16(b[2:4])
	seq := binary.BigEndian.Uint32(b[4:8])
	ack := binary.BigEndian.Uint32(b[8:12])
	hdrLen := int(b[12]>>4) * 4
	flags := b[13]
	win := binary.BigEndian.Uint16(b[14:16])
	csum := binary.BigEndian.Uint16(b[16:18])
	urg := binary.BigEndian.Uint16(b[18:20])

	if hdrLen < 20 || len(data) < off+hdrLen {
		hdrLen = 20
	}
	payloadOff := off + hdrLen
	payloadLen := max(0, len(data)-payloadOff)
	flagStr := formatTCPFlags(flags)

	p.SrcPort = srcPort
	p.DstPort = dstPort
	p.PayloadOffset = payloadOff
	p.PayloadLen = payloadLen
	p.TCP = &TCPMeta{
		SrcPort:    srcPort,
		DstPort:    dstPort,
		Seq:        seq,
		Ack:        ack,
		Flags:      flags,
		FlagStr:    flagStr,
		Window:     win,
		PayloadLen: payloadLen,
	}

	if win == 0 && (flags&0x04 == 0) && (flags&0x02 == 0) {
		p.TCP.IsZeroWindow = true
		p.Anomalies = append(p.Anomalies, "ZERO_WINDOW")
	}
	if flags&0x04 != 0 {
		p.Anomalies = append(p.Anomalies, "RST")
	}

	p.Info = fmt.Sprintf("%d → %d [%s] Seq=%d Ack=%d Win=%d Len=%d", srcPort, dstPort, flagStr, seq, ack, win, payloadLen)
	if buildTree {
		fields := []Field{
			{Name: "Source Port", Value: strconv.Itoa(int(srcPort)), Offset: off, Length: 2},
			{Name: "Destination Port", Value: strconv.Itoa(int(dstPort)), Offset: off + 2, Length: 2},
			{Name: "Sequence Number (raw)", Value: strconv.FormatUint(uint64(seq), 10), Offset: off + 4, Length: 4},
			{Name: "Acknowledgment Number (raw)", Value: strconv.FormatUint(uint64(ack), 10), Offset: off + 8, Length: 4},
			{Name: "Header Length", Value: fmt.Sprintf("%d bytes", hdrLen), Offset: off + 12, Length: 1},
			{Name: "Flags", Value: fmt.Sprintf("0x%02x [%s]", flags, flagStr), Offset: off + 13, Length: 1},
			{Name: "Window Size", Value: strconv.Itoa(int(win)), Offset: off + 14, Length: 2},
			{Name: "Checksum", Value: fmt.Sprintf("0x%04x", csum), Offset: off + 16, Length: 2},
			{Name: "Urgent Pointer", Value: strconv.Itoa(int(urg)), Offset: off + 18, Length: 2},
		}
		if hdrLen > 20 {
			fields = append(fields, Field{
				Name:   "TCP Options",
				Value:  fmt.Sprintf("%d bytes", hdrLen-20),
				Offset: off + 20,
				Length: hdrLen - 20,
			})
		}
		p.Layers = append(p.Layers, Layer{
			Name:    "Transmission Control Protocol (TCP)",
			Summary: fmt.Sprintf("Src Port: %d, Dst Port: %d, [%s], Len: %d", srcPort, dstPort, flagStr, payloadLen),
			Offset:  off,
			Length:  hdrLen,
			Fields:  fields,
		})
	}

	if payloadLen > 0 {
		dissectAppPayload(p, data, payloadOff, payloadLen, true, buildTree)
	}
}

func dissectUDP(p *Packet, data []byte, off int, buildTree bool) {
	p.Transport = "UDP"
	p.Protocol = "UDP"
	if len(data) < off+8 {
		p.Info = "Truncated UDP datagram"
		return
	}
	b := data[off:]
	srcPort := binary.BigEndian.Uint16(b[0:2])
	dstPort := binary.BigEndian.Uint16(b[2:4])
	udpLen := int(binary.BigEndian.Uint16(b[4:6]))
	csum := binary.BigEndian.Uint16(b[6:8])

	payloadOff := off + 8
	payloadLen := max(0, len(data)-payloadOff)
	if udpLen >= 8 && udpLen-8 < payloadLen {
		payloadLen = udpLen - 8
	}

	p.SrcPort = srcPort
	p.DstPort = dstPort
	p.PayloadOffset = payloadOff
	p.PayloadLen = payloadLen
	p.Info = fmt.Sprintf("%d → %d Len=%d", srcPort, dstPort, payloadLen)

	if buildTree {
		p.Layers = append(p.Layers, Layer{
			Name:    "User Datagram Protocol (UDP)",
			Summary: fmt.Sprintf("Src Port: %d, Dst Port: %d, Len: %d", srcPort, dstPort, payloadLen),
			Offset:  off,
			Length:  8,
			Fields: []Field{
				{Name: "Source Port", Value: strconv.Itoa(int(srcPort)), Offset: off, Length: 2},
				{Name: "Destination Port", Value: strconv.Itoa(int(dstPort)), Offset: off + 2, Length: 2},
				{Name: "Length", Value: strconv.Itoa(udpLen), Offset: off + 4, Length: 2},
				{Name: "Checksum", Value: fmt.Sprintf("0x%04x", csum), Offset: off + 6, Length: 2},
			},
		})
	}

	if payloadLen > 0 {
		dissectAppPayload(p, data, payloadOff, payloadLen, false, buildTree)
	}
}

func dissectAppPayload(p *Packet, data []byte, off, length int, isTCP, buildTree bool) {
	payload := data[off : off+length]

	// 1. DNS (port 53 / 5353 on UDP)
	if !isTCP && (p.SrcPort == 53 || p.DstPort == 53 || p.SrcPort == 5353 || p.DstPort == 5353) {
		if dissectDNS(p, payload, off, buildTree) {
			return
		}
	}

	// 2. HTTP/1.x
	if isTCP && tryDissectHTTP(p, payload, off, buildTree) {
		return
	}

	// 3. TLS / SSL record
	if isTCP && tryDissectTLS(p, payload, off, buildTree) {
		return
	}

	// 4. WebSocket frame
	if isTCP && tryDissectWebSocket(p, payload, off, buildTree) {
		return
	}

	// 5. SSH banner
	if isTCP && bytes.HasPrefix(payload, []byte("SSH-")) {
		line := strings.TrimSpace(string(payload))
		if idx := strings.IndexAny(line, "\r\n"); idx > 0 {
			line = line[:idx]
		}
		p.Protocol = "SSH"
		p.Info = "Protocol: " + line
		p.PayloadText = line
		if buildTree {
			p.Layers = append(p.Layers, Layer{
				Name:    "SSH Protocol",
				Summary: line,
				Offset:  off,
				Length:  length,
				Fields:  []Field{{Name: "Banner", Value: line, Offset: off, Length: length}},
			})
		}
		return
	}

	// 6. Syslog / Readable Text / JSON payload
	previewLimit := 256
	if buildTree {
		previewLimit = 16384
	}
	txt := safeTextPreview(payload, previewLimit)
	if txt != "" {
		p.PayloadText = txt
		if !isTCP && (p.DstPort == 514 || p.DstPort == 5140 || (len(payload) > 3 && payload[0] == '<' && bytes.IndexByte(payload[:min(6, len(payload))], '>') > 1)) {
			p.Protocol = "SYSLOG"
			p.Info = truncate(txt, 110)
			if buildTree {
				p.Layers = append(p.Layers, Layer{
					Name:    "Syslog / Telemetry Message",
					Summary: truncate(txt, 90),
					Offset:  off,
					Length:  length,
					Fields:  []Field{{Name: "Message", Value: txt, Offset: off, Length: length}},
				})
			}
			return
		}
		if strings.HasPrefix(strings.TrimSpace(txt), "{") || strings.HasPrefix(strings.TrimSpace(txt), "[") {
			if buildTree {
				p.Layers = append(p.Layers, Layer{
					Name:    "JSON / Text Payload",
					Summary: truncate(txt, 90),
					Offset:  off,
					Length:  length,
					Fields:  []Field{{Name: "Body", Value: txt, Offset: off, Length: length}},
				})
			}
			return
		}
	}

	if buildTree {
		p.Layers = append(p.Layers, Layer{
			Name:    "Data Payload",
			Summary: fmt.Sprintf("%d bytes", length),
			Offset:  off,
			Length:  length,
			Fields:  []Field{{Name: "Data", Value: fmt.Sprintf("%d bytes", length), Offset: off, Length: length}},
		})
	}
}

func dissectDNS(p *Packet, payload []byte, baseOff int, buildTree bool) bool {
	if len(payload) < 12 {
		return false
	}
	txID := binary.BigEndian.Uint16(payload[0:2])
	flags := binary.BigEndian.Uint16(payload[2:4])
	isResp := (flags & 0x8000) != 0
	rcode := uint8(flags & 0x000f)
	qdCount := int(binary.BigEndian.Uint16(payload[4:6]))
	anCount := int(binary.BigEndian.Uint16(payload[6:8]))

	if qdCount > 32 || anCount > 64 {
		return false
	}

	fields := []Field{
		{Name: "Transaction ID", Value: fmt.Sprintf("0x%04x", txID), Offset: baseOff, Length: 2},
		{Name: "Flags", Value: fmt.Sprintf("0x%04x (%s, %s)", flags, boolStr(isResp, "Response", "Query"), dnsRCodeName(rcode)), Offset: baseOff + 2, Length: 2},
		{Name: "Questions", Value: strconv.Itoa(qdCount), Offset: baseOff + 4, Length: 2},
		{Name: "Answer RRs", Value: strconv.Itoa(anCount), Offset: baseOff + 6, Length: 2},
	}

	pos := 12
	var questions []string
	for i := 0; i < qdCount && pos < len(payload); i++ {
		qStart := pos
		name, nextPos := readDNSName(payload, pos)
		if nextPos+4 > len(payload) {
			break
		}
		qtype := binary.BigEndian.Uint16(payload[nextPos : nextPos+2])
		pos = nextPos + 4
		qStr := fmt.Sprintf("%s %s", dnsTypeName(qtype), name)
		questions = append(questions, qStr)
		fields = append(fields, Field{
			Name:   fmt.Sprintf("Query %d", i+1),
			Value:  qStr,
			Offset: baseOff + qStart,
			Length: pos - qStart,
		})
	}

	var answers []string
	for i := 0; i < anCount && pos < len(payload); i++ {
		aStart := pos
		name, nextPos := readDNSName(payload, pos)
		if nextPos+10 > len(payload) {
			break
		}
		rtype := binary.BigEndian.Uint16(payload[nextPos : nextPos+2])
		ttl := binary.BigEndian.Uint32(payload[nextPos+4 : nextPos+8])
		rdLen := int(binary.BigEndian.Uint16(payload[nextPos+8 : nextPos+10]))
		rdataStart := nextPos + 10
		if rdataStart+rdLen > len(payload) {
			break
		}
		rdata := payload[rdataStart : rdataStart+rdLen]
		pos = rdataStart + rdLen

		val := fmt.Sprintf("%d bytes", rdLen)
		switch rtype {
		case 1:
			if len(rdata) == 4 {
				val = net.IP(rdata).String()
			}
		case 28:
			if len(rdata) == 16 {
				val = net.IP(rdata).String()
			}
		case 5, 2, 12:
			n, _ := readDNSName(payload, rdataStart)
			val = n
		case 16:
			if len(rdata) > 1 {
				val = string(rdata[1:])
			}
		}
		ansStr := fmt.Sprintf("%s %s %s (TTL %ds)", name, dnsTypeName(rtype), val, ttl)
		answers = append(answers, ansStr)
		fields = append(fields, Field{
			Name:   fmt.Sprintf("Answer %d", i+1),
			Value:  ansStr,
			Offset: baseOff + aStart,
			Length: pos - aStart,
		})
	}

	p.Protocol = "DNS"
	p.DNS = &DNSMeta{
		TxID:       txID,
		IsResponse: isResp,
		RCode:      rcode,
		RCodeName:  dnsRCodeName(rcode),
		Questions:  questions,
		Answers:    answers,
	}

	if isResp {
		p.SessionPhase = "RES"
		if rcode != 0 {
			p.Anomalies = append(p.Anomalies, "DNS_ERROR")
			p.Info = fmt.Sprintf("Standard query response 0x%04x %s %s", txID, dnsRCodeName(rcode), strings.Join(questions, ", "))
		} else if len(answers) > 0 {
			p.Info = fmt.Sprintf("Standard query response 0x%04x %s → %s", txID, strings.Join(questions, ", "), strings.Join(answers, ", "))
		} else {
			p.Info = fmt.Sprintf("Standard query response 0x%04x %s", txID, strings.Join(questions, ", "))
		}
	} else {
		p.SessionPhase = "REQ"
		p.Info = fmt.Sprintf("Standard query 0x%04x %s", txID, strings.Join(questions, ", "))
	}

	p.PayloadText = strings.Join(append(append([]string{}, questions...), answers...), " | ")
	if buildTree {
		p.Layers = append(p.Layers, Layer{
			Name:    "Domain Name System (DNS)",
			Summary: p.Info,
			Offset:  baseOff,
			Length:  len(payload),
			Fields:  fields,
		})
	}
	return true
}

func readDNSName(msg []byte, offset int) (string, int) {
	var labels []string
	origNext := -1
	pos := offset
	for jumps := 0; jumps < 16 && pos < len(msg); jumps++ {
		l := int(msg[pos])
		if l == 0 {
			if origNext == -1 {
				origNext = pos + 1
			}
			break
		}
		if l&0xc0 == 0xc0 {
			if pos+1 >= len(msg) {
				break
			}
			ptr := int(binary.BigEndian.Uint16(msg[pos:pos+2]) & 0x3fff)
			if origNext == -1 {
				origNext = pos + 2
			}
			pos = ptr
			continue
		}
		pos++
		if pos+l > len(msg) {
			break
		}
		labels = append(labels, string(msg[pos:pos+l]))
		pos += l
	}
	if origNext == -1 {
		origNext = pos
	}
	if len(labels) == 0 {
		return ".", origNext
	}
	return strings.Join(labels, "."), origNext
}

var httpMethods = []string{"GET ", "POST ", "PUT ", "DELETE ", "PATCH ", "HEAD ", "OPTIONS "}

func tryDissectHTTP(p *Packet, payload []byte, baseOff int, buildTree bool) bool {
	isReq := false
	isRes := bytes.HasPrefix(payload, []byte("HTTP/1."))
	if !isRes {
		for _, m := range httpMethods {
			if bytes.HasPrefix(payload, []byte(m)) {
				isReq = true
				break
			}
		}
	}
	if !isReq && !isRes {
		return false
	}

	hdrEnd := bytes.Index(payload, []byte("\r\n\r\n"))
	hdrBytes := payload
	var bodyBytes []byte
	bodyOff := baseOff + len(payload)
	if hdrEnd >= 0 {
		hdrBytes = payload[:hdrEnd]
		bodyBytes = payload[hdrEnd+4:]
		bodyOff = baseOff + hdrEnd + 4
	}

	lines := strings.Split(string(hdrBytes), "\r\n")
	if len(lines) == 0 {
		return false
	}
	firstLine := lines[0]
	parts := strings.SplitN(firstLine, " ", 3)
	if len(parts) < 2 {
		return false
	}

	meta := &HTTPMeta{
		IsRequest: isReq,
	}
	var fields []Field
	if buildTree {
		meta.Headers = make(map[string]string)
		fields = []Field{
			{Name: "Start Line", Value: firstLine, Offset: baseOff, Length: len(firstLine)},
		}
	}

	if isReq {
		meta.Method = parts[0]
		meta.URI = parts[1]
		if len(parts) == 3 {
			meta.Version = parts[2]
		}
		p.SessionPhase = "REQ"
		p.Info = fmt.Sprintf("%s %s %s", meta.Method, meta.URI, meta.Version)
	} else {
		meta.Version = parts[0]
		code, _ := strconv.Atoi(parts[1])
		meta.StatusCode = code
		if len(parts) == 3 {
			meta.StatusText = parts[2]
		}
		p.SessionPhase = "RES"
		p.Info = fmt.Sprintf("%s %d %s", meta.Version, meta.StatusCode, meta.StatusText)
		if code >= 400 {
			p.Anomalies = append(p.Anomalies, "HTTP_ERROR")
		}
	}

	curOff := baseOff + len(firstLine) + 2
	for _, line := range lines[1:] {
		if k, v, ok := strings.Cut(line, ":"); ok {
			key := strings.TrimSpace(k)
			val := strings.TrimSpace(v)
			if buildTree {
				meta.Headers[key] = val
				fields = append(fields, Field{
					Name:   key,
					Value:  val,
					Offset: curOff,
					Length: len(line),
				})
			}
			if strings.EqualFold(key, "Host") {
				meta.Host = val
			} else if strings.EqualFold(key, "Content-Type") {
				meta.ContentType = val
			} else if strings.EqualFold(key, "Content-Encoding") {
				meta.ContentEncoding = val
			} else if strings.EqualFold(key, "Transfer-Encoding") {
				meta.TransferEncoding = val
			}
		}
		curOff += len(line) + 2
	}

	var decodedBody []byte
	var decodedEnc string
	if len(bodyBytes) > 0 {
		meta.BodyOffset = bodyOff
		if buildTree {
			if dec, enc, ok := DecodeHTTPBody(bodyBytes, meta.ContentEncoding, meta.TransferEncoding, 256*1024); ok {
				decodedBody = dec
				decodedEnc = enc
				meta.BodyDecoded = true
				meta.DecodedBodyLen = len(dec)
				meta.BodyPreview = safeTextPreview(dec, 65536)
			} else {
				meta.BodyPreview = safeTextPreview(bodyBytes, 32768)
			}
			bodyLabel := "Message Body"
			if meta.BodyDecoded && decodedEnc != "" {
				bodyLabel = fmt.Sprintf("Message Body (Decoded %s, %dB → %dB)", decodedEnc, len(bodyBytes), len(decodedBody))
			}
			fields = append(fields, Field{
				Name:   bodyLabel,
				Value:  truncate(meta.BodyPreview, 240),
				Offset: bodyOff,
				Length: len(bodyBytes),
			})
		}
	}

	p.Protocol = "HTTP"
	p.HTTP = meta
	if buildTree {
		if meta.BodyDecoded && hdrEnd >= 0 {
			bodyText := safeTextPreview(decodedBody, 65536)
			if bodyText != "" {
				p.PayloadText = string(hdrBytes) + "\r\n\r\n" + bodyText
			} else {
				p.PayloadText = safeTextPreview(payload, 65536)
			}
		} else {
			p.PayloadText = safeTextPreview(payload, 65536)
		}
		p.Layers = append(p.Layers, Layer{
			Name:    "Hypertext Transfer Protocol (HTTP)",
			Summary: p.Info,
			Offset:  baseOff,
			Length:  len(payload),
			Fields:  fields,
		})
	} else {
		p.PayloadText = safeTextPreview(payload, 256)
	}
	return true
}

func tryDissectTLS(p *Packet, payload []byte, baseOff int, buildTree bool) bool {
	if len(payload) < 5 {
		return false
	}
	ct := payload[0]
	if ct < 20 || ct > 23 {
		return false
	}
	verMajor, verMinor := payload[1], payload[2]
	if verMajor != 3 || verMinor > 4 {
		return false
	}
	recLen := int(binary.BigEndian.Uint16(payload[3:5]))
	if recLen == 0 || recLen > 16384+2048 {
		return false
	}

	recType := tlsContentTypeName(ct)
	verStr := tlsVersionName(verMajor, verMinor)
	meta := &TLSMeta{
		RecordType: recType,
		Version:    verStr,
	}

	fields := []Field{
		{Name: "Content Type", Value: fmt.Sprintf("%s (%d)", recType, ct), Offset: baseOff, Length: 1},
		{Name: "Record Version", Value: verStr, Offset: baseOff + 1, Length: 2},
		{Name: "Record Length", Value: strconv.Itoa(recLen), Offset: baseOff + 3, Length: 2},
	}

	info := fmt.Sprintf("%s %s", verStr, recType)
	if ct == 22 && len(payload) >= 9 {
		hsType := payload[5]
		hsName := tlsHandshakeName(hsType)
		meta.HandshakeType = hsName
		fields = append(fields, Field{Name: "Handshake Type", Value: hsName, Offset: baseOff + 5, Length: 1})
		info = fmt.Sprintf("%s %s", verStr, hsName)

		if hsType == 1 {
			if sni, sniOff, sniLen := extractTLSSNI(payload[5:]); sni != "" {
				meta.SNI = sni
				fields = append(fields, Field{Name: "Server Name (SNI)", Value: sni, Offset: baseOff + 5 + sniOff, Length: sniLen})
				info = fmt.Sprintf("TLS Client Hello (SNI=%s)", sni)
				p.PayloadText = "SNI: " + sni
			}
			p.SessionPhase = "HANDSHAKE"
		} else if hsType == 2 {
			p.SessionPhase = "HANDSHAKE"
			if len(payload) >= 44 {
				sidLen := int(payload[43])
				csPos := 44 + sidLen
				if csPos+2 <= len(payload) {
					cs := binary.BigEndian.Uint16(payload[csPos : csPos+2])
					meta.CipherSuite = fmt.Sprintf("0x%04x (%s)", cs, tlsCipherName(cs))
					fields = append(fields, Field{Name: "Cipher Suite", Value: meta.CipherSuite, Offset: baseOff + csPos, Length: 2})
					info = fmt.Sprintf("TLS Server Hello (%s)", tlsCipherName(cs))
				}
			}
		}
	} else if ct == 23 {
		info = fmt.Sprintf("%s Application Data (%d bytes)", verStr, recLen)
	} else if ct == 21 {
		p.Anomalies = append(p.Anomalies, "TLS_ALERT")
	}

	p.Protocol = "TLS"
	p.TLS = meta
	p.Info = info
	if buildTree {
		p.Layers = append(p.Layers, Layer{
			Name:    "Transport Layer Security (TLS)",
			Summary: info,
			Offset:  baseOff,
			Length:  min(len(payload), 5+recLen),
			Fields:  fields,
		})
	}
	return true
}

func extractTLSSNI(hs []byte) (string, int, int) {
	// hs starts at HandshakeType (1 byte) + Length (3 bytes) + ClientVersion (2) + Random (32) = 38
	if len(hs) < 42 {
		return "", 0, 0
	}
	pos := 38
	sidLen := int(hs[pos])
	pos += 1 + sidLen
	if pos+2 > len(hs) {
		return "", 0, 0
	}
	csLen := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(hs) {
		return "", 0, 0
	}
	compLen := int(hs[pos])
	pos += 1 + compLen
	if pos+2 > len(hs) {
		return "", 0, 0
	}
	extTotal := int(binary.BigEndian.Uint16(hs[pos : pos+2]))
	pos += 2
	extEnd := min(len(hs), pos+extTotal)
	for pos+4 <= extEnd {
		extType := binary.BigEndian.Uint16(hs[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(hs[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			break
		}
		if extType == 0x0000 && extLen >= 5 {
			// SNI list length (2) + name type (1) + name length (2) + name
			nameLen := int(binary.BigEndian.Uint16(hs[pos+3 : pos+5]))
			if pos+5+nameLen <= extEnd {
				return string(hs[pos+5 : pos+5+nameLen]), pos + 5, nameLen
			}
		}
		pos += extLen
	}
	return "", 0, 0
}

func tryDissectWebSocket(p *Packet, payload []byte, baseOff int, buildTree bool) bool {
	if len(payload) < 2 {
		return false
	}
	b0, b1 := payload[0], payload[1]
	// Expect FIN=1, RSV=0, opcode in {1 (text), 2 (binary), 8 (close), 9 (ping), 10 (pong)}
	if b0&0x70 != 0 {
		return false
	}
	opcode := b0 & 0x0f
	if opcode != 1 && opcode != 8 && opcode != 9 && opcode != 10 {
		return false
	}
	masked := (b1 & 0x80) != 0
	pLen := int(b1 & 0x7f)
	hdrLen := 2
	if pLen == 126 {
		if len(payload) < 4 {
			return false
		}
		pLen = int(binary.BigEndian.Uint16(payload[2:4]))
		hdrLen = 4
	} else if pLen == 127 {
		return false
	}
	maskOff := hdrLen
	if masked {
		hdrLen += 4
	}
	if hdrLen+pLen != len(payload) {
		return false
	}

	body := make([]byte, pLen)
	copy(body, payload[hdrLen:hdrLen+pLen])
	if masked {
		mask := payload[maskOff : maskOff+4]
		for i := range body {
			body[i] ^= mask[i%4]
		}
	}
	if opcode == 1 && !utf8.Valid(body) {
		return false
	}

	text := string(body)
	p.Protocol = "WS"
	if buildTree {
		p.PayloadText = text
	} else {
		p.PayloadText = truncate(text, 256)
	}
	opName := map[byte]string{1: "Text", 8: "Close", 9: "Ping", 10: "Pong"}[opcode]
	p.Info = fmt.Sprintf("WebSocket %s (%dB): %s", opName, pLen, truncate(text, 90))
	if buildTree {
		p.Layers = append(p.Layers, Layer{
			Name:    "WebSocket Frame",
			Summary: p.Info,
			Offset:  baseOff,
			Length:  len(payload),
			Fields: []Field{
				{Name: "Opcode", Value: fmt.Sprintf("%s (%d)", opName, opcode), Offset: baseOff, Length: 1},
				{Name: "Masked", Value: strconv.FormatBool(masked), Offset: baseOff + 1, Length: 1},
				{Name: "Payload Length", Value: strconv.Itoa(pLen), Offset: baseOff + 1, Length: hdrLen - 1},
				{Name: "Payload", Value: text, Offset: baseOff + hdrLen, Length: pLen},
			},
		})
	}
	return true
}

func formatTCPFlags(f uint8) string {
	var parts []string
	if f&0x02 != 0 {
		parts = append(parts, "SYN")
	}
	if f&0x10 != 0 {
		parts = append(parts, "ACK")
	}
	if f&0x08 != 0 {
		parts = append(parts, "PSH")
	}
	if f&0x01 != 0 {
		parts = append(parts, "FIN")
	}
	if f&0x04 != 0 {
		parts = append(parts, "RST")
	}
	if f&0x20 != 0 {
		parts = append(parts, "URG")
	}
	if len(parts) == 0 {
		return "NONE"
	}
	return strings.Join(parts, ",")
}

func linkTypeName(lt uint32) string {
	switch lt {
	case pcapio.LinkTypeNull:
		return "BSD Loopback (0)"
	case pcapio.LinkTypeEthernet:
		return "Ethernet (1)"
	case pcapio.LinkTypeRaw:
		return "Raw IP (101)"
	case pcapio.LinkTypeLoop:
		return "OpenBSD Loopback (108)"
	case pcapio.LinkTypeLinuxSLL:
		return "Linux SLL (113)"
	case pcapio.LinkTypeLinuxSLL2:
		return "Linux SLL2 (276)"
	default:
		return fmt.Sprintf("DLT %d", lt)
	}
}

func etherTypeName(et uint16) string {
	switch et {
	case 0x0800:
		return "IPv4"
	case 0x0806:
		return "ARP"
	case 0x8100:
		return "802.1Q VLAN"
	case 0x86dd:
		return "IPv6"
	default:
		return "Unknown"
	}
}

func ipProtoName(p byte) string {
	switch p {
	case 1:
		return "ICMP"
	case 6:
		return "TCP"
	case 17:
		return "UDP"
	case 58:
		return "ICMPv6"
	default:
		return fmt.Sprintf("PROTO-%d", p)
	}
}

func icmpTypeName(t byte, v6 bool) string {
	if v6 {
		switch t {
		case 128:
			return "Echo Request"
		case 129:
			return "Echo Reply"
		case 135:
			return "Neighbor Solicitation"
		case 136:
			return "Neighbor Advertisement"
		default:
			return fmt.Sprintf("Type %d", t)
		}
	}
	switch t {
	case 0:
		return "Echo Reply"
	case 3:
		return "Destination Unreachable"
	case 8:
		return "Echo Request"
	case 11:
		return "Time Exceeded"
	default:
		return fmt.Sprintf("Type %d", t)
	}
}

func dnsTypeName(t uint16) string {
	switch t {
	case 1:
		return "A"
	case 2:
		return "NS"
	case 5:
		return "CNAME"
	case 12:
		return "PTR"
	case 15:
		return "MX"
	case 16:
		return "TXT"
	case 28:
		return "AAAA"
	case 33:
		return "SRV"
	case 65:
		return "HTTPS"
	default:
		return fmt.Sprintf("TYPE%d", t)
	}
}

func dnsRCodeName(rc uint8) string {
	switch rc {
	case 0:
		return "NOERROR"
	case 1:
		return "FORMERR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 4:
		return "NOTIMP"
	case 5:
		return "REFUSED"
	default:
		return fmt.Sprintf("RCODE%d", rc)
	}
}

func tlsContentTypeName(ct byte) string {
	switch ct {
	case 20:
		return "ChangeCipherSpec"
	case 21:
		return "Alert"
	case 22:
		return "Handshake"
	case 23:
		return "Application Data"
	default:
		return fmt.Sprintf("Type-%d", ct)
	}
}

func tlsVersionName(maj, min byte) string {
	if maj == 3 {
		switch min {
		case 0:
			return "SSLv3"
		case 1:
			return "TLSv1.0"
		case 2:
			return "TLSv1.1"
		case 3:
			return "TLSv1.2"
		case 4:
			return "TLSv1.3"
		}
	}
	return fmt.Sprintf("TLS %d.%d", maj, min)
}

func tlsHandshakeName(t byte) string {
	switch t {
	case 1:
		return "Client Hello"
	case 2:
		return "Server Hello"
	case 11:
		return "Certificate"
	case 12:
		return "Server Key Exchange"
	case 14:
		return "Server Hello Done"
	case 16:
		return "Client Key Exchange"
	case 20:
		return "Finished"
	default:
		return fmt.Sprintf("Handshake(%d)", t)
	}
}

func tlsCipherName(cs uint16) string {
	switch cs {
	case 0x1301:
		return "TLS_AES_128_GCM_SHA256"
	case 0x1302:
		return "TLS_AES_256_GCM_SHA384"
	case 0x1303:
		return "TLS_CHACHA20_POLY1305_SHA256"
	case 0xc02f:
		return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256"
	case 0xc030:
		return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384"
	default:
		return fmt.Sprintf("0x%04x", cs)
	}
}

func safeTextPreview(b []byte, limit int) string {
	if len(b) == 0 {
		return ""
	}
	if len(b) > limit {
		b = b[:limit]
	}
	printable := 0
	for _, c := range b {
		if (c >= 32 && c < 127) || c == '\n' || c == '\r' || c == '\t' || c >= 0x80 {
			printable++
		}
	}
	if float64(printable)/float64(len(b)) < 0.72 {
		return ""
	}
	var sb strings.Builder
	sb.Grow(len(b))
	for _, c := range b {
		if c == 0 {
			continue
		}
		if c < 32 && c != '\n' && c != '\r' && c != '\t' {
			sb.WriteByte('.')
		} else {
			sb.WriteByte(c)
		}
	}
	return sb.String()
}

func truncate(s string, maxLen int) string {
	s = strings.ReplaceAll(s, "\r\n", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	if len(s) <= maxLen {
		return s
	}
	return s[:maxLen-1] + "…"
}

func boolStr(cond bool, t, f string) string {
	if cond {
		return t
	}
	return f
}
