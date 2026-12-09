package pcapio

import (
	"encoding/binary"
	"net"
	"strings"
	"time"
)

// GenerateTestPackets creates a synthetic multi-protocol packet fixture for unit tests,
// covering ARP, DNS (OK + NXDOMAIN), HTTP/1.1 (200 OK + 500 error + JSON payloads),
// TCP lifecycle (clean FIN, RST abort, Retransmission, Active WS stream),
// TLS 1.3 handshake with SNI, ICMP ping, and UDP telemetry.
func GenerateTestPackets() []*RawPacket {
	base := time.Now().UTC().Add(-15 * time.Second).Truncate(time.Millisecond)
	cur := base
	advance := func(ms int) time.Time {
		cur = cur.Add(time.Duration(ms) * time.Millisecond)
		return cur
	}

	clientMAC := []byte{0x02, 0x42, 0xac, 0x11, 0x00, 0x42}
	gwMAC := []byte{0x00, 0x1a, 0x2b, 0x3c, 0x4d, 0x01}
	bcastMAC := []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}

	clientIP := net.ParseIP("192.0.2.42").To4()
	gwIP := net.ParseIP("192.0.2.1").To4()
	dnsIP := net.ParseIP("198.51.100.53").To4()
	apiIP := net.ParseIP("203.0.113.10").To4()
	authIP := net.ParseIP("192.0.2.18").To4()
	wsIP := net.ParseIP("192.0.2.55").To4()
	telemetryIP := net.ParseIP("192.0.2.99").To4()
	pingIP := net.ParseIP("198.51.100.8").To4()

	var pkts []*RawPacket
	emit := func(ts time.Time, frame []byte) {
		pkts = append(pkts, &RawPacket{
			Timestamp:   ts,
			CaptureLen:  len(frame),
			OriginalLen: len(frame),
			LinkType:    LinkTypeEthernet,
			Data:        frame,
		})
	}

	// 1. ARP Request & Reply
	emit(advance(0), buildARP(clientMAC, bcastMAC, 1, clientMAC, clientIP, []byte{0, 0, 0, 0, 0, 0}, gwIP))
	emit(advance(4), buildARP(gwMAC, clientMAC, 2, gwMAC, gwIP, clientMAC, clientIP))

	// 2. DNS Queries & Responses
	emit(advance(18), buildUDPFrame(clientMAC, gwMAC, clientIP, dnsIP, 54120, 53, buildDNSQuery(0x4a11, "api.example.test", 1)))
	emit(advance(14), buildUDPFrame(gwMAC, clientMAC, dnsIP, clientIP, 53, 54120, buildDNSResponse(0x4a11, "api.example.test", 1, 0, apiIP)))

	emit(advance(22), buildUDPFrame(clientMAC, gwMAC, clientIP, dnsIP, 54121, 53, buildDNSQuery(0x4a12, "auth.example.test", 1)))
	emit(advance(11), buildUDPFrame(gwMAC, clientMAC, dnsIP, clientIP, 53, 54121, buildDNSResponse(0x4a12, "auth.example.test", 1, 0, authIP)))

	// DNS NXDOMAIN error
	emit(advance(19), buildUDPFrame(clientMAC, gwMAC, clientIP, dnsIP, 54122, 53, buildDNSQuery(0x4a13, "deprecated-v1.example.test", 1)))
	emit(advance(16), buildUDPFrame(gwMAC, clientMAC, dnsIP, clientIP, 53, 54122, buildDNSResponse(0x4a13, "deprecated-v1.example.test", 1, 3, nil)))

	// 3. Session A: HTTP/1.1 Clean Lifecycle (Auth & Orders API)
	cSeq, sSeq := uint32(100001), uint32(500001)
	emit(advance(35), buildTCPFrame(clientMAC, gwMAC, clientIP, authIP, 51402, 8080, cSeq, 0, tcpSYN, nil))
	cSeq++
	emit(advance(18), buildTCPFrame(gwMAC, clientMAC, authIP, clientIP, 8080, 51402, sSeq, cSeq, tcpSYN|tcpACK, nil))
	sSeq++
	emit(advance(2), buildTCPFrame(clientMAC, gwMAC, clientIP, authIP, 51402, 8080, cSeq, sSeq, tcpACK, nil))

	req1 := []byte("POST /api/v1/auth/login HTTP/1.1\r\nHost: auth.example.test:8080\r\nContent-Type: application/json\r\nUser-Agent: WireRemora-Test/1.0\r\nContent-Length: 56\r\n\r\n{\"username\":\"user@example.test\",\"scope\":\"read:packets\"}")
	emit(advance(8), buildTCPFrame(clientMAC, gwMAC, clientIP, authIP, 51402, 8080, cSeq, sSeq, tcpPSH|tcpACK, req1))
	cSeq += uint32(len(req1))
	emit(advance(3), buildTCPFrame(gwMAC, clientMAC, authIP, clientIP, 8080, 51402, sSeq, cSeq, tcpACK, nil))

	res1 := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Request-Id: req-99481a\r\nContent-Length: 82\r\n\r\n{\"session\":\"sample-session-token-001\",\"user\":\"alice\",\"expires_in\":3600,\"role\":\"ok\"}")
	emit(advance(42), buildTCPFrame(gwMAC, clientMAC, authIP, clientIP, 8080, 51402, sSeq, cSeq, tcpPSH|tcpACK, res1))
	sSeq += uint32(len(res1))
	emit(advance(2), buildTCPFrame(clientMAC, gwMAC, clientIP, authIP, 51402, 8080, cSeq, sSeq, tcpACK, nil))

	req2 := []byte("GET /api/v1/orders?status=pending HTTP/1.1\r\nHost: auth.example.test:8080\r\nX-Session-Token: sample-session-token-001\r\nAccept: application/json\r\n\r\n")
	emit(advance(65), buildTCPFrame(clientMAC, gwMAC, clientIP, authIP, 51402, 8080, cSeq, sSeq, tcpPSH|tcpACK, req2))
	cSeq += uint32(len(req2))

	res2 := []byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nX-Request-Id: req-99482b\r\nContent-Length: 121\r\n\r\n{\"orders\":[{\"id\":\"ORD-4401\",\"amount\":14900,\"currency\":\"KRW\"},{\"id\":\"ORD-4402\",\"amount\":32000,\"currency\":\"KRW\"}],\"total\":2}")
	emit(advance(28), buildTCPFrame(gwMAC, clientMAC, authIP, clientIP, 8080, 51402, sSeq, cSeq, tcpPSH|tcpACK, res2))
	sSeq += uint32(len(res2))
	emit(advance(3), buildTCPFrame(clientMAC, gwMAC, clientIP, authIP, 51402, 8080, cSeq, sSeq, tcpACK, nil))

	// Clean FIN teardown
	emit(advance(50), buildTCPFrame(clientMAC, gwMAC, clientIP, authIP, 51402, 8080, cSeq, sSeq, tcpFIN|tcpACK, nil))
	cSeq++
	emit(advance(12), buildTCPFrame(gwMAC, clientMAC, authIP, clientIP, 8080, 51402, sSeq, cSeq, tcpFIN|tcpACK, nil))
	sSeq++
	emit(advance(2), buildTCPFrame(clientMAC, gwMAC, clientIP, authIP, 51402, 8080, cSeq, sSeq, tcpACK, nil))

	// 4. Session B: TLS 1.3 HTTPS to api.example.test:443 (with real SNI & ALPN!)
	tcSeq, tsSeq := uint32(200001), uint32(700001)
	emit(advance(40), buildTCPFrame(clientMAC, gwMAC, clientIP, apiIP, 52110, 443, tcSeq, 0, tcpSYN, nil))
	tcSeq++
	emit(advance(24), buildTCPFrame(gwMAC, clientMAC, apiIP, clientIP, 443, 52110, tsSeq, tcSeq, tcpSYN|tcpACK, nil))
	tsSeq++
	emit(advance(2), buildTCPFrame(clientMAC, gwMAC, clientIP, apiIP, 52110, 443, tcSeq, tsSeq, tcpACK, nil))

	clientHello := buildTLSClientHello("api.example.test")
	emit(advance(6), buildTCPFrame(clientMAC, gwMAC, clientIP, apiIP, 52110, 443, tcSeq, tsSeq, tcpPSH|tcpACK, clientHello))
	tcSeq += uint32(len(clientHello))

	serverHello := buildTLSServerHello()
	emit(advance(29), buildTCPFrame(gwMAC, clientMAC, apiIP, clientIP, 443, 52110, tsSeq, tcSeq, tcpPSH|tcpACK, serverHello))
	tsSeq += uint32(len(serverHello))

	appData1 := buildTLSAppData(184)
	emit(advance(10), buildTCPFrame(clientMAC, gwMAC, clientIP, apiIP, 52110, 443, tcSeq, tsSeq, tcpPSH|tcpACK, appData1))
	tcSeq += uint32(len(appData1))

	appData2 := buildTLSAppData(612)
	emit(advance(34), buildTCPFrame(gwMAC, clientMAC, apiIP, clientIP, 443, 52110, tsSeq, tcSeq, tcpPSH|tcpACK, appData2))
	tsSeq += uint32(len(appData2))
	emit(advance(2), buildTCPFrame(clientMAC, gwMAC, clientIP, apiIP, 52110, 443, tcSeq, tsSeq, tcpACK, nil))

	// TLS Close
	emit(advance(120), buildTCPFrame(clientMAC, gwMAC, clientIP, apiIP, 52110, 443, tcSeq, tsSeq, tcpFIN|tcpACK, nil))
	tcSeq++
	emit(advance(22), buildTCPFrame(gwMAC, clientMAC, apiIP, clientIP, 443, 52110, tsSeq, tcSeq, tcpFIN|tcpACK, nil))
	tsSeq++
	emit(advance(2), buildTCPFrame(clientMAC, gwMAC, clientIP, apiIP, 52110, 443, tcSeq, tsSeq, tcpACK, nil))

	// 5. Session C: HTTP 500 Failure + TCP Retransmission + RST Abort
	ecSeq, esSeq := uint32(300001), uint32(800001)
	emit(advance(80), buildTCPFrame(clientMAC, gwMAC, clientIP, authIP, 51499, 8080, ecSeq, 0, tcpSYN, nil))
	ecSeq++
	emit(advance(19), buildTCPFrame(gwMAC, clientMAC, authIP, clientIP, 8080, 51499, esSeq, ecSeq, tcpSYN|tcpACK, nil))
	esSeq++
	emit(advance(3), buildTCPFrame(clientMAC, gwMAC, clientIP, authIP, 51499, 8080, ecSeq, esSeq, tcpACK, nil))

	errReq := []byte("POST /api/v1/payments/charge HTTP/1.1\r\nHost: auth.example.test:8080\r\nContent-Type: application/json\r\nContent-Length: 52\r\n\r\n{\"order_id\":\"ORD-4402\",\"amount\":32000,\"retry\":false}")
	emit(advance(10), buildTCPFrame(clientMAC, gwMAC, clientIP, authIP, 51499, 8080, ecSeq, esSeq, tcpPSH|tcpACK, errReq))
	// Intentional TCP Retransmission (same seq!)
	emit(advance(210), buildTCPFrame(clientMAC, gwMAC, clientIP, authIP, 51499, 8080, ecSeq, esSeq, tcpPSH|tcpACK, errReq))
	ecSeq += uint32(len(errReq))

	errRes := []byte("HTTP/1.1 500 Internal Server Error\r\nContent-Type: application/json\r\nX-Trace-Id: trace-err-7721\r\nContent-Length: 88\r\n\r\n{\"error\":\"database_timeout\",\"message\":\"upstream postgres pool exhausted\",\"retryable\":true}")
	emit(advance(145), buildTCPFrame(gwMAC, clientMAC, authIP, clientIP, 8080, 51499, esSeq, ecSeq, tcpPSH|tcpACK, errRes))
	esSeq += uint32(len(errRes))

	// Abrupt RST from server
	emit(advance(15), buildTCPFrame(gwMAC, clientMAC, authIP, clientIP, 8080, 51499, esSeq, ecSeq, tcpRST|tcpACK, nil))

	// 6. Session D: Active WebSocket Live Stream (remains ESTABLISHED)
	wcSeq, wsSeq := uint32(400001), uint32(900001)
	emit(advance(60), buildTCPFrame(clientMAC, gwMAC, clientIP, wsIP, 53008, 9000, wcSeq, 0, tcpSYN, nil))
	wcSeq++
	emit(advance(9), buildTCPFrame(gwMAC, clientMAC, wsIP, clientIP, 9000, 53008, wsSeq, wcSeq, tcpSYN|tcpACK, nil))
	wsSeq++
	emit(advance(2), buildTCPFrame(clientMAC, gwMAC, clientIP, wsIP, 53008, 9000, wcSeq, wsSeq, tcpACK, nil))

	wsUpgradeReq := []byte("GET /ws/events HTTP/1.1\r\nHost: ws.example.test:9000\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n")
	emit(advance(5), buildTCPFrame(clientMAC, gwMAC, clientIP, wsIP, 53008, 9000, wcSeq, wsSeq, tcpPSH|tcpACK, wsUpgradeReq))
	wcSeq += uint32(len(wsUpgradeReq))

	wsUpgradeRes := []byte("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
	emit(advance(14), buildTCPFrame(gwMAC, clientMAC, wsIP, clientIP, 9000, 53008, wsSeq, wcSeq, tcpPSH|tcpACK, wsUpgradeRes))
	wsSeq += uint32(len(wsUpgradeRes))

	wsMsg1 := buildWSServerTextFrame(`{"event":"subscribed","channel":"alerts","node":"edge-node-01"}`)
	emit(advance(110), buildTCPFrame(gwMAC, clientMAC, wsIP, clientIP, 9000, 53008, wsSeq, wcSeq, tcpPSH|tcpACK, wsMsg1))
	wsSeq += uint32(len(wsMsg1))

	wsMsg2 := buildWSServerTextFrame(`{"event":"alert","severity":"warn","service":"payments","latency_ms":412,"message":"database_timeout spike"}`)
	emit(advance(240), buildTCPFrame(gwMAC, clientMAC, wsIP, clientIP, 9000, 53008, wsSeq, wcSeq, tcpPSH|tcpACK, wsMsg2))
	wsSeq += uint32(len(wsMsg2))
	emit(advance(4), buildTCPFrame(clientMAC, gwMAC, clientIP, wsIP, 53008, 9000, wcSeq, wsSeq, tcpACK, nil))

	// 7. ICMP Echo Request & Reply
	for seq := uint16(1); seq <= 3; seq++ {
		emit(advance(180), buildICMPFrame(clientMAC, gwMAC, clientIP, pingIP, 8, 0, 0x1337, seq, []byte("wireremora-ping-probe")))
		emit(advance(11+int(seq)*2), buildICMPFrame(gwMAC, clientMAC, pingIP, clientIP, 0, 0, 0x1337, seq, []byte("wireremora-ping-probe")))
	}

	// 8. UDP Telemetry / Syslog Stream
	metrics := []string{
		`<134>remora-agent[412]: host=edge-node-01 cpu=38.4% mem=64.2% rx_mbps=124.5 status=healthy`,
		`<134>remora-agent[412]: host=edge-node-01 cpu=41.9% mem=65.0% rx_mbps=148.2 status=healthy`,
		`<132>remora-agent[412]: host=edge-node-01 cpu=79.1% mem=74.8% rx_mbps=310.7 status=degraded reason=database_timeout`,
	}
	for _, m := range metrics {
		emit(advance(290), buildUDPFrame(clientMAC, gwMAC, clientIP, telemetryIP, 49812, 5140, []byte(m)))
	}

	return pkts
}

const (
	tcpFIN = 0x01
	tcpSYN = 0x02
	tcpRST = 0x04
	tcpPSH = 0x08
	tcpACK = 0x10
)

func ethHeader(srcMAC, dstMAC []byte, etherType uint16) []byte {
	hdr := make([]byte, 14)
	copy(hdr[0:6], dstMAC)
	copy(hdr[6:12], srcMAC)
	binary.BigEndian.PutUint16(hdr[12:14], etherType)
	return hdr
}

func buildARP(srcMAC, dstMAC []byte, op uint16, sha, spa, tha, tpa []byte) []byte {
	arp := make([]byte, 28)
	binary.BigEndian.PutUint16(arp[0:2], 1)      // Ethernet
	binary.BigEndian.PutUint16(arp[2:4], 0x0800) // IPv4
	arp[4] = 6
	arp[5] = 4
	binary.BigEndian.PutUint16(arp[6:8], op)
	copy(arp[8:14], sha)
	copy(arp[14:18], spa)
	copy(arp[18:24], tha)
	copy(arp[24:28], tpa)
	return append(ethHeader(srcMAC, dstMAC, 0x0806), arp...)
}

var ipIDCounter uint16 = 0x1000

func buildIPv4(srcIP, dstIP []byte, proto byte, payload []byte) []byte {
	ipIDCounter++
	hdr := make([]byte, 20)
	hdr[0] = 0x45
	hdr[1] = 0
	binary.BigEndian.PutUint16(hdr[2:4], uint16(20+len(payload)))
	binary.BigEndian.PutUint16(hdr[4:6], ipIDCounter)
	binary.BigEndian.PutUint16(hdr[6:8], 0x4000) // DF
	hdr[8] = 64
	hdr[9] = proto
	copy(hdr[12:16], srcIP)
	copy(hdr[16:20], dstIP)
	binary.BigEndian.PutUint16(hdr[10:12], inetChecksum(hdr))
	return append(hdr, payload...)
}

func buildTCPFrame(srcMAC, dstMAC, srcIP, dstIP []byte, srcPort, dstPort uint16, seq, ack uint32, flags byte, payload []byte) []byte {
	tcp := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(tcp[0:2], srcPort)
	binary.BigEndian.PutUint16(tcp[2:4], dstPort)
	binary.BigEndian.PutUint32(tcp[4:8], seq)
	binary.BigEndian.PutUint32(tcp[8:12], ack)
	tcp[12] = 0x50 // 20 bytes
	tcp[13] = flags
	binary.BigEndian.PutUint16(tcp[14:16], 65535)
	copy(tcp[20:], payload)
	binary.BigEndian.PutUint16(tcp[16:18], pseudoChecksum(srcIP, dstIP, 6, tcp))
	return append(ethHeader(srcMAC, dstMAC, 0x0800), buildIPv4(srcIP, dstIP, 6, tcp)...)
}

func buildUDPFrame(srcMAC, dstMAC, srcIP, dstIP []byte, srcPort, dstPort uint16, payload []byte) []byte {
	udp := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(udp[0:2], srcPort)
	binary.BigEndian.PutUint16(udp[2:4], dstPort)
	binary.BigEndian.PutUint16(udp[4:6], uint16(len(udp)))
	copy(udp[8:], payload)
	binary.BigEndian.PutUint16(udp[6:8], pseudoChecksum(srcIP, dstIP, 17, udp))
	return append(ethHeader(srcMAC, dstMAC, 0x0800), buildIPv4(srcIP, dstIP, 17, udp)...)
}

func buildICMPFrame(srcMAC, dstMAC, srcIP, dstIP []byte, icmpType, code byte, id, seq uint16, payload []byte) []byte {
	icmp := make([]byte, 8+len(payload))
	icmp[0] = icmpType
	icmp[1] = code
	binary.BigEndian.PutUint16(icmp[4:6], id)
	binary.BigEndian.PutUint16(icmp[6:8], seq)
	copy(icmp[8:], payload)
	binary.BigEndian.PutUint16(icmp[2:4], inetChecksum(icmp))
	return append(ethHeader(srcMAC, dstMAC, 0x0800), buildIPv4(srcIP, dstIP, 1, icmp)...)
}

func encodeDNSName(name string) []byte {
	var out []byte
	for _, label := range strings.Split(strings.TrimSuffix(name, "."), ".") {
		out = append(out, byte(len(label)))
		out = append(out, []byte(label)...)
	}
	out = append(out, 0)
	return out
}

func buildDNSQuery(id uint16, name string, qtype uint16) []byte {
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x0100) // Standard query, RD=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)      // QDCOUNT=1
	q := encodeDNSName(name)
	tail := make([]byte, 4)
	binary.BigEndian.PutUint16(tail[0:2], qtype)
	binary.BigEndian.PutUint16(tail[2:4], 1) // IN
	return append(append(hdr, q...), tail...)
}

func buildDNSResponse(id uint16, name string, qtype uint16, rcode uint16, ip net.IP) []byte {
	hdr := make([]byte, 12)
	binary.BigEndian.PutUint16(hdr[0:2], id)
	binary.BigEndian.PutUint16(hdr[2:4], 0x8180|(rcode&0x0f)) // QR=1, RD=1, RA=1
	binary.BigEndian.PutUint16(hdr[4:6], 1)                    // QDCOUNT=1
	if ip != nil {
		binary.BigEndian.PutUint16(hdr[6:8], 1) // ANCOUNT=1
	}
	q := encodeDNSName(name)
	qtail := make([]byte, 4)
	binary.BigEndian.PutUint16(qtail[0:2], qtype)
	binary.BigEndian.PutUint16(qtail[2:4], 1)
	msg := append(append(hdr, q...), qtail...)
	if ip != nil {
		ans := []byte{
			0xc0, 0x0c, // pointer to name at offset 12
			0x00, 0x01, // Type A
			0x00, 0x01, // Class IN
			0x00, 0x00, 0x01, 0x2c, // TTL 300s
			0x00, 0x04, // RDLENGTH 4
		}
		ans = append(ans, ip.To4()...)
		msg = append(msg, ans...)
	}
	return msg
}

func buildTLSClientHello(sni string) []byte {
	// Build SNI extension (type 0x0000)
	sniBytes := []byte(sni)
	sniEntry := make([]byte, 3+len(sniBytes))
	sniEntry[0] = 0x00 // host_name
	binary.BigEndian.PutUint16(sniEntry[1:3], uint16(len(sniBytes)))
	copy(sniEntry[3:], sniBytes)

	sniList := make([]byte, 2+len(sniEntry))
	binary.BigEndian.PutUint16(sniList[0:2], uint16(len(sniEntry)))
	copy(sniList[2:], sniEntry)

	sniExt := make([]byte, 4+len(sniList))
	binary.BigEndian.PutUint16(sniExt[0:2], 0x0000)
	binary.BigEndian.PutUint16(sniExt[2:4], uint16(len(sniList)))
	copy(sniExt[4:], sniList)

	// Supported Versions extension (0x002b) -> TLS 1.3 (0x0304)
	svExt := []byte{0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04}

	exts := append(sniExt, svExt...)

	body := make([]byte, 0, 128)
	body = append(body, 0x03, 0x03)              // Legacy version TLS 1.2
	body = append(body, make([]byte, 32)...)     // Client Random
	body = append(body, 0x00)                    // Session ID len 0
	body = append(body, 0x00, 0x04, 0x13, 0x01, 0x13, 0x02) // TLS_AES_128_GCM_SHA256, TLS_AES_256_GCM_SHA384
	body = append(body, 0x01, 0x00)              // Compression methods: null
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(exts)))
	body = append(body, extLen...)
	body = append(body, exts...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x01 // ClientHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16 // Handshake
	rec[1] = 0x03
	rec[2] = 0x01 // TLS 1.0 record header
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func buildTLSServerHello() []byte {
	svExt := []byte{0x00, 0x2b, 0x00, 0x02, 0x03, 0x04} // TLS 1.3
	body := make([]byte, 0, 64)
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0x00)       // session id len
	body = append(body, 0x13, 0x01) // TLS_AES_128_GCM_SHA256
	body = append(body, 0x00)       // compression
	extLen := make([]byte, 2)
	binary.BigEndian.PutUint16(extLen, uint16(len(svExt)))
	body = append(body, extLen...)
	body = append(body, svExt...)

	hs := make([]byte, 4+len(body))
	hs[0] = 0x02 // ServerHello
	hs[1] = byte(len(body) >> 16)
	hs[2] = byte(len(body) >> 8)
	hs[3] = byte(len(body))
	copy(hs[4:], body)

	rec := make([]byte, 5+len(hs))
	rec[0] = 0x16
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(len(hs)))
	copy(rec[5:], hs)
	return rec
}

func buildTLSAppData(n int) []byte {
	rec := make([]byte, 5+n)
	rec[0] = 0x17 // Application Data
	rec[1] = 0x03
	rec[2] = 0x03
	binary.BigEndian.PutUint16(rec[3:5], uint16(n))
	for i := 0; i < n; i++ {
		rec[5+i] = byte((i*37 + 19) & 0xff)
	}
	return rec
}

func buildWSServerTextFrame(text string) []byte {
	payload := []byte(text)
	if len(payload) < 126 {
		out := make([]byte, 2+len(payload))
		out[0] = 0x81 // FIN=1, opcode=1 (text)
		out[1] = byte(len(payload))
		copy(out[2:], payload)
		return out
	}
	out := make([]byte, 4+len(payload))
	out[0] = 0x81
	out[1] = 126
	binary.BigEndian.PutUint16(out[2:4], uint16(len(payload)))
	copy(out[4:], payload)
	return out
}

func inetChecksum(data []byte) uint16 {
	var sum uint32
	for i := 0; i+1 < len(data); i += 2 {
		sum += uint32(binary.BigEndian.Uint16(data[i : i+2]))
	}
	if len(data)%2 == 1 {
		sum += uint32(data[len(data)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xffff) + (sum >> 16)
	}
	return ^uint16(sum)
}

func pseudoChecksum(srcIP, dstIP []byte, proto byte, segment []byte) uint16 {
	var pseudo [12]byte
	copy(pseudo[0:4], srcIP)
	copy(pseudo[4:8], dstIP)
	pseudo[8] = 0
	pseudo[9] = proto
	binary.BigEndian.PutUint16(pseudo[10:12], uint16(len(segment)))
	buf := make([]byte, 12+len(segment))
	copy(buf[:12], pseudo[:])
	copy(buf[12:], segment)
	return inetChecksum(buf)
}
