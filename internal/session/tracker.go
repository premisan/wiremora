package session

import (
	"fmt"
	"sort"
	"time"

	"github.com/premisan/wiremora/internal/dissect"
)

// Curated high-visibility session palette (tuned for dark UI contrast).
var sessionPalette = []string{
	"#38bdf8", // sky
	"#a78bfa", // violet
	"#34d399", // emerald
	"#fbbf24", // amber
	"#60a5fa", // blue
	"#22d3ee", // cyan
	"#f97316", // orange
	"#818cf8", // indigo
	"#4ade80", // green
	"#e879f9", // fuchsia
	"#facc15", // yellow
	"#2dd4bf", // teal
}

// StreamChunk represents one directional application payload chunk in a session.
type StreamChunk struct {
	PacketID    int       `json:"packetId"`
	PacketIDs   []int     `json:"packetIds,omitempty"`
	Timestamp   time.Time `json:"timestamp"`
	RelSec      float64   `json:"relSec"`
	Direction   string    `json:"direction"` // "c2s" or "s2c"
	Protocol    string    `json:"protocol"`
	Summary     string    `json:"summary"`
	Data        []byte    `json:"-"`
	Text        string    `json:"text"`
	RawText     string    `json:"rawText,omitempty"`
	Hex         string    `json:"hex"`
	Size        int       `json:"size"`
	Decoded     bool      `json:"decoded,omitempty"`
	Encoding    string    `json:"encoding,omitempty"`
	DecodedSize int       `json:"decodedSize,omitempty"`
}

// TimelineEvent is a single arrow/event on the Connection Sequence Diagram.
type TimelineEvent struct {
	PacketID         int       `json:"packetId"`
	Timestamp        time.Time `json:"timestamp"`
	RelTimeSec       float64   `json:"relTimeSec"`
	SessionElapsedMs float64   `json:"sessionElapsedMs"`
	DeltaMs          float64   `json:"deltaMs"`
	Direction        string    `json:"direction"` // "c2s" or "s2c"
	Protocol         string    `json:"protocol"`
	Phase            string    `json:"phase"`
	TCPFlags         string    `json:"tcpFlags,omitempty"`
	Length           int       `json:"length"`
	PayloadLen       int       `json:"payloadLen"`
	Info             string    `json:"info"`
	Anomalies        []string  `json:"anomalies,omitempty"`
	RelatedPacket    int       `json:"relatedPacket,omitempty"`
	Marked           bool      `json:"marked,omitempty"`
	MarkNote         string    `json:"markNote,omitempty"`
}

// Session tracks a single bidirectional network conversation/connection from open to close.
type Session struct {
	ID            int       `json:"id"`
	Key           string    `json:"key"`
	Color         string    `json:"color"`
	Transport     string    `json:"transport"`
	Protocol      string    `json:"protocol"` // Highest observed protocol (HTTP, TLS, WS, DNS, ...)
	ClientIP      string    `json:"clientIp"`
	ClientPort    uint16    `json:"clientPort,omitempty"`
	ServerIP      string    `json:"serverIp"`
	ServerPort    uint16    `json:"serverPort,omitempty"`
	HostName      string    `json:"hostName,omitempty"` // SNI, HTTP Host, or DNS queried domain
	State         string    `json:"state"`              // SYN_SENT, ESTABLISHED, CLOSING, CLOSED, RESET, ACTIVE, COMPLETE
	StartTime     time.Time `json:"startTime"`
	EndTime       time.Time `json:"endTime"`
	DurationMs    float64   `json:"durationMs"`
	HandshakeMs   float64   `json:"handshakeMs,omitempty"`
	PacketCount   int       `json:"packetCount"`
	BytesTotal    int       `json:"bytesTotal"`
	BytesC2S      int       `json:"bytesC2S"`
	BytesS2C      int       `json:"bytesS2C"`
	RetransCount  int       `json:"retransCount"`
	AnomalyCount  int       `json:"anomalyCount"`
	Anomalies     []string  `json:"anomalies,omitempty"`
	PacketIDs     []int     `json:"-"`

	// Internal TCP & pairing state
	cBaseSeq     uint32
	sBaseSeq     uint32
	hasCBase     bool
	hasSBase     bool
	cMaxNextSeq  uint32
	sMaxNextSeq  uint32
	cSeqPkts     map[uint32]*dissect.Packet
	sSeqPkts     map[uint32]*dissect.Packet
	synTime      time.Time
	finFromC     bool
	finFromS     bool
	lastReqPkt   *dissect.Packet
	dnsQueries   map[uint16]*dissect.Packet
	anomalySet   map[string]bool
	payloadPkts  int
}

// SessionDetail includes session metadata plus lazily built, paginated timeline events and stream chunks.
type SessionDetail struct {
	*Session
	TotalEvents int             `json:"totalEvents"`
	EventOffset int             `json:"eventOffset"`
	Events      []TimelineEvent `json:"events"`
	TotalChunks int             `json:"totalChunks"`
	ChunkOffset int             `json:"chunkOffset"`
	Chunks      []StreamChunk   `json:"chunks"`
}

// Tracker maintains all active and completed sessions for a capture.
type Tracker struct {
	sessions []*Session
	byKey    map[string]*Session
	byID     map[int]*Session
	nextID   int
	firstTS  time.Time
	lastTS   time.Time
}

// NewTracker constructs an empty session Tracker.
func NewTracker() *Tracker {
	return &Tracker{
		byKey:  make(map[string]*Session),
		byID:   make(map[int]*Session),
		nextID: 1,
	}
}

// Reset clears all tracked sessions.
func (t *Tracker) Reset() {
	t.sessions = nil
	t.byKey = make(map[string]*Session)
	t.byID = make(map[int]*Session)
	t.nextID = 1
	t.firstTS = time.Time{}
	t.lastTS = time.Time{}
}

// Track associates a dissected Packet with its Session, updates TCP/flow state,
// computes relative times & sequence numbers, links related packets, and records stream chunks.
func (t *Tracker) Track(p *dissect.Packet) *Session {
	if t.firstTS.IsZero() {
		t.firstTS = p.Timestamp
		p.RelTimeSec = 0
		p.DeltaMs = 0
	} else {
		p.RelTimeSec = p.Timestamp.Sub(t.firstTS).Seconds()
		p.DeltaMs = float64(p.Timestamp.Sub(t.lastTS).Microseconds()) / 1000.0
	}
	t.lastTS = p.Timestamp

	key, clientIP, clientPort, serverIP, serverPort := canonicalKey(p)
	if key == "" {
		return nil
	}

	s, ok := t.byKey[key]
	if !ok {
		id := t.nextID
		t.nextID++
		s = &Session{
			ID:         id,
			Key:        key,
			Color:      sessionPalette[(id-1)%len(sessionPalette)],
			Transport:  p.Transport,
			Protocol:   p.Protocol,
			ClientIP:   clientIP,
			ClientPort: clientPort,
			ServerIP:   serverIP,
			ServerPort: serverPort,
			State:      initialState(p),
			StartTime:  p.Timestamp,
			EndTime:    p.Timestamp,
			cSeqPkts:   make(map[uint32]*dissect.Packet),
			sSeqPkts:   make(map[uint32]*dissect.Packet),
			dnsQueries: make(map[uint16]*dissect.Packet),
			anomalySet: make(map[string]bool),
		}
		t.sessions = append(t.sessions, s)
		t.byKey[key] = s
		t.byID[id] = s
	}

	// Determine packet direction relative to session client -> server
	dir := "c2s"
	if p.SrcIP == s.ServerIP && p.SrcPort == s.ServerPort && (p.SrcIP != s.ClientIP || p.SrcPort != s.ClientPort) {
		dir = "s2c"
	}

	s.EndTime = p.Timestamp
	s.DurationMs = float64(s.EndTime.Sub(s.StartTime).Microseconds()) / 1000.0
	s.PacketCount++
	s.BytesTotal += p.OriginalLen
	if dir == "c2s" {
		s.BytesC2S += p.OriginalLen
	} else {
		s.BytesS2C += p.OriginalLen
	}
	s.PacketIDs = append(s.PacketIDs, p.ID)

	// Upgrade session highest-level protocol
	if protoRank(p.Protocol) > protoRank(s.Protocol) {
		s.Protocol = p.Protocol
	}

	// Extract human-friendly hostname (SNI / HTTP Host / DNS query)
	if s.HostName == "" {
		if p.TLS != nil && p.TLS.SNI != "" {
			s.HostName = p.TLS.SNI
		} else if p.HTTP != nil && p.HTTP.Host != "" {
			s.HostName = p.HTTP.Host
		} else if p.DNS != nil && len(p.DNS.Questions) > 0 {
			s.HostName = p.DNS.Questions[0]
		}
	}

	p.SessionID = s.ID
	p.SessionColor = s.Color
	p.Direction = dir

	// Update TCP state machine & sequence tracking
	if p.TCP != nil {
		t.updateTCP(s, p, dir)
	} else if p.DNS != nil {
		if !p.DNS.IsResponse {
			s.dnsQueries[p.DNS.TxID] = p
			s.State = "QUERY"
		} else {
			if reqPkt, found := s.dnsQueries[p.DNS.TxID]; found {
				p.RelatedPacket = reqPkt.ID
				p.RelationType = "DNS_QUERY"
				if reqPkt.RelatedPacket == 0 {
					reqPkt.RelatedPacket = p.ID
					reqPkt.RelationType = "DNS_ANSWER"
				}
			}
			s.State = "COMPLETE"
		}
	} else if p.Transport == "ICMP" || p.Transport == "ICMPv6" || p.Transport == "ARP" {
		if p.SessionPhase == "REQ" {
			s.lastReqPkt = p
			s.State = "ACTIVE"
		} else if p.SessionPhase == "RES" {
			if s.lastReqPkt != nil {
				p.RelatedPacket = s.lastReqPkt.ID
				if p.Transport == "ARP" {
					p.RelationType = "ARP_REQ"
					s.lastReqPkt.RelatedPacket = p.ID
					s.lastReqPkt.RelationType = "ARP_REPLY"
				} else {
					p.RelationType = "ICMP_REQ"
					s.lastReqPkt.RelatedPacket = p.ID
					s.lastReqPkt.RelationType = "ICMP_REPLY"
				}
				s.lastReqPkt = nil
			}
			s.State = "COMPLETE"
		}
	} else {
		s.State = "ACTIVE"
		if p.SessionPhase == "" {
			p.SessionPhase = "DATA"
		}
	}

	// Pair HTTP Request <-> Response (skip duplicate retransmissions)
	if p.HTTP != nil && (p.TCP == nil || !p.TCP.IsRetrans) {
		if p.HTTP.IsRequest {
			s.lastReqPkt = p
		} else if s.lastReqPkt != nil {
			p.RelatedPacket = s.lastReqPkt.ID
			p.RelationType = "HTTP_REQ"
			if s.lastReqPkt.RelatedPacket == 0 {
				s.lastReqPkt.RelatedPacket = p.ID
				s.lastReqPkt.RelationType = "HTTP_RES"
			}
			s.lastReqPkt = nil
		}
	}

	// Record anomalies onto session
	for _, a := range p.Anomalies {
		s.AnomalyCount++
		if !s.anomalySet[a] {
			s.anomalySet[a] = true
			s.Anomalies = append(s.Anomalies, a)
		}
	}

	// Count non-retransmission payload packets for Follow Stream badge (chunks are built lazily on demand)
	if p.PayloadLen > 0 {
		isRetrans := p.TCP != nil && p.TCP.IsRetrans
		if !isRetrans {
			s.payloadPkts++
		}
	}

	return s
}

func (t *Tracker) updateTCP(s *Session, p *dissect.Packet, dir string) {
	tcp := p.TCP
	syn := tcp.Flags&0x02 != 0
	ack := tcp.Flags&0x10 != 0
	fin := tcp.Flags&0x01 != 0
	rst := tcp.Flags&0x04 != 0

	// Initialize relative sequence bases
	if dir == "c2s" {
		if !s.hasCBase {
			s.cBaseSeq = tcp.Seq
			s.hasCBase = true
			s.cMaxNextSeq = tcp.Seq
		}
		tcp.RelSeq = tcp.Seq - s.cBaseSeq
		if s.hasSBase && ack {
			tcp.RelAck = tcp.Ack - s.sBaseSeq
		}
		// Retransmission check for data segments
		if tcp.PayloadLen > 0 {
			nextSeq := tcp.Seq + uint32(tcp.PayloadLen)
			if seqLessThan(tcp.Seq, s.cMaxNextSeq) {
				tcp.IsRetrans = true
				p.Anomalies = append(p.Anomalies, "RETRANSMISSION")
				p.SessionPhase = "RETRANS"
				p.Info = "[TCP Retransmission] " + p.Info
				s.RetransCount++
				if orig, ok := s.cSeqPkts[tcp.Seq]; ok {
					p.RelatedPacket = orig.ID
					p.RelationType = "RETRANS_OF"
				}
			} else {
				if seqGreaterThan(nextSeq, s.cMaxNextSeq) {
					s.cMaxNextSeq = nextSeq
				}
				if len(s.cSeqPkts) < 2048 {
					s.cSeqPkts[tcp.Seq] = p
				}
			}
		} else if syn {
			s.cMaxNextSeq = tcp.Seq + 1
		}
	} else {
		if !s.hasSBase {
			s.sBaseSeq = tcp.Seq
			s.hasSBase = true
			s.sMaxNextSeq = tcp.Seq
		}
		tcp.RelSeq = tcp.Seq - s.sBaseSeq
		if s.hasCBase && ack {
			tcp.RelAck = tcp.Ack - s.cBaseSeq
		}
		if tcp.PayloadLen > 0 {
			nextSeq := tcp.Seq + uint32(tcp.PayloadLen)
			if seqLessThan(tcp.Seq, s.sMaxNextSeq) {
				tcp.IsRetrans = true
				p.Anomalies = append(p.Anomalies, "RETRANSMISSION")
				p.SessionPhase = "RETRANS"
				p.Info = "[TCP Retransmission] " + p.Info
				s.RetransCount++
				if orig, ok := s.sSeqPkts[tcp.Seq]; ok {
					p.RelatedPacket = orig.ID
					p.RelationType = "RETRANS_OF"
				}
			} else {
				if seqGreaterThan(nextSeq, s.sMaxNextSeq) {
					s.sMaxNextSeq = nextSeq
				}
				if len(s.sSeqPkts) < 2048 {
					s.sSeqPkts[tcp.Seq] = p
				}
			}
		} else if syn {
			s.sMaxNextSeq = tcp.Seq + 1
		}
	}

	// State machine transitions & phase tagging
	switch {
	case rst:
		s.State = "RESET"
		p.SessionPhase = "RESET"
	case syn && !ack:
		s.State = "SYN_SENT"
		s.synTime = p.Timestamp
		p.SessionPhase = "HANDSHAKE"
	case syn && ack:
		s.State = "SYN_RCVD"
		p.SessionPhase = "HANDSHAKE"
	case fin:
		if dir == "c2s" {
			s.finFromC = true
		} else {
			s.finFromS = true
		}
		if s.finFromC && s.finFromS {
			s.State = "CLOSED"
			p.SessionPhase = "CLOSED"
		} else {
			s.State = "CLOSING"
			p.SessionPhase = "CLOSING"
		}
	default:
		if s.State == "SYN_RCVD" && ack && tcp.PayloadLen == 0 {
			s.State = "ESTABLISHED"
			if !s.synTime.IsZero() {
				s.HandshakeMs = float64(p.Timestamp.Sub(s.synTime).Microseconds()) / 1000.0
			}
			p.SessionPhase = "ESTABLISHED"
		} else if s.finFromC && s.finFromS && s.State != "CLOSED" {
			s.State = "CLOSED"
			p.SessionPhase = "CLOSED"
		} else if s.State == "SYN_SENT" || s.State == "SYN_RCVD" {
			s.State = "ESTABLISHED"
		}
		if p.SessionPhase == "" {
			if tcp.PayloadLen > 0 {
				p.SessionPhase = "DATA"
			} else if s.finFromC && s.finFromS {
				p.SessionPhase = "CLOSED"
			} else {
				p.SessionPhase = "ACK"
			}
		}
	}
}

// Sessions returns all tracked sessions sorted by ID.
func (t *Tracker) Sessions() []*Session {
	out := make([]*Session, len(t.sessions))
	copy(out, t.sessions)
	sort.Slice(out, func(i, j int) bool { return out[i].ID < out[j].ID })
	return out
}

// BuildDetail lazily constructs paginated timeline events and Follow-Stream chunks
// from the session's PacketIDs without keeping duplicate copies in RAM.
func BuildDetail(
	s *Session,
	packets []*dissect.Packet,
	readRaw func(id int) []byte,
	eventOffset, eventLimit, chunkOffset, chunkLimit int,
) *SessionDetail {
	if s == nil {
		return nil
	}
	if eventOffset < 0 {
		eventOffset = 0
	}
	if eventLimit <= 0 {
		eventLimit = 500
	}
	if chunkOffset < 0 {
		chunkOffset = 0
	}
	if chunkLimit <= 0 {
		chunkLimit = 200
	}

	totalEvents := len(s.PacketIDs)
	endEv := min(totalEvents, eventOffset+eventLimit)
	var events []TimelineEvent
	if eventOffset < totalEvents {
		events = make([]TimelineEvent, 0, endEv-eventOffset)
		var prevTS time.Time
		if eventOffset > 0 {
			prevPID := s.PacketIDs[eventOffset-1]
			if prevPID >= 1 && prevPID <= len(packets) {
				prevTS = packets[prevPID-1].Timestamp
			}
		}
		for i := eventOffset; i < endEv; i++ {
			pid := s.PacketIDs[i]
			if pid < 1 || pid > len(packets) {
				continue
			}
			p := packets[pid-1]
			var deltaMs float64
			if !prevTS.IsZero() {
				deltaMs = float64(p.Timestamp.Sub(prevTS).Microseconds()) / 1000.0
			}
			prevTS = p.Timestamp
			elapsedMs := float64(p.Timestamp.Sub(s.StartTime).Microseconds()) / 1000.0
			var tcpFlags string
			if p.TCP != nil {
				tcpFlags = p.TCP.FlagStr
			}
			events = append(events, TimelineEvent{
				PacketID:         p.ID,
				Timestamp:        p.Timestamp,
				RelTimeSec:       p.RelTimeSec,
				SessionElapsedMs: elapsedMs,
				DeltaMs:          deltaMs,
				Direction:        p.Direction,
				Protocol:         p.Protocol,
				Phase:            p.SessionPhase,
				TCPFlags:         tcpFlags,
				Length:           p.OriginalLen,
				PayloadLen:       p.PayloadLen,
				Info:             p.Info,
				Anomalies:        p.Anomalies,
				RelatedPacket:    p.RelatedPacket,
				Marked:           p.Marked,
				MarkNote:         p.MarkNote,
			})
		}
	}

	var chunks []StreamChunk
	totalChunks := 0
	if isHTTPSession(s, packets) {
		allHTTPChunks := buildHTTPStreamChunks(s, packets, readRaw)
		totalChunks = len(allHTTPChunks)
		if chunkOffset < totalChunks {
			end := chunkOffset + chunkLimit
			if end > totalChunks {
				end = totalChunks
			}
			chunks = allHTTPChunks[chunkOffset:end]
		}
	} else {
		for _, pid := range s.PacketIDs {
			if pid < 1 || pid > len(packets) {
				continue
			}
			p := packets[pid-1]
			if p.PayloadLen <= 0 || (p.TCP != nil && p.TCP.IsRetrans) {
				continue
			}
			if totalChunks >= chunkOffset && len(chunks) < chunkLimit {
				raw := p.Raw
				if raw == nil && readRaw != nil {
					raw = readRaw(p.ID)
				}
				if p.PayloadOffset >= 0 && p.PayloadOffset+p.PayloadLen <= len(raw) {
					rawPayload := raw[p.PayloadOffset : p.PayloadOffset+p.PayloadLen]
					text := printableUTF8OrASCII(rawPayload, 16384)
					chunks = append(chunks, StreamChunk{
						PacketID:  p.ID,
						Timestamp: p.Timestamp,
						RelSec:    p.RelTimeSec,
						Direction: p.Direction,
						Protocol:  p.Protocol,
						Summary:   p.Info,
						Text:      text,
						Hex:       formatCompactHex(rawPayload, 2048),
						Size:      len(rawPayload),
					})
				}
			}
			totalChunks++
		}
	}

	return &SessionDetail{
		Session:     s,
		TotalEvents: totalEvents,
		EventOffset: eventOffset,
		Events:      events,
		TotalChunks: totalChunks,
		ChunkOffset: chunkOffset,
		Chunks:      chunks,
	}
}

// GetSession returns a lightweight SessionDetail (use BuildDetail for lazy events & chunks).
func (t *Tracker) GetSession(id int) *SessionDetail {
	s, ok := t.byID[id]
	if !ok {
		return nil
	}
	return &SessionDetail{
		Session:     s,
		TotalEvents: len(s.PacketIDs),
		TotalChunks: s.payloadPkts,
	}
}

// GetSessionByID returns the Session struct for a session ID.
func (t *Tracker) GetSessionByID(id int) *Session {
	return t.byID[id]
}

func canonicalKey(p *dissect.Packet) (key, cIP string, cPort uint16, sIP string, sPort uint16) {
	if p.SrcIP == "" && p.DstIP == "" {
		return "", "", 0, "", 0
	}
	if p.Transport == "TCP" || p.Transport == "UDP" {
		a := fmt.Sprintf("%s:%d", p.SrcIP, p.SrcPort)
		b := fmt.Sprintf("%s:%d", p.DstIP, p.DstPort)
		if a < b {
			key = fmt.Sprintf("%s|%s|%s", p.Transport, a, b)
		} else {
			key = fmt.Sprintf("%s|%s|%s", p.Transport, b, a)
		}
		// Heuristic: first packet sender is client unless srcPort is well-known and dstPort is ephemeral
		if p.SrcPort < 1024 && p.DstPort >= 1024 {
			return key, p.DstIP, p.DstPort, p.SrcIP, p.SrcPort
		}
		return key, p.SrcIP, p.SrcPort, p.DstIP, p.DstPort
	}
	a, b := p.SrcIP, p.DstIP
	if a > b {
		a, b = b, a
	}
	key = fmt.Sprintf("%s|%s|%s", p.Transport, a, b)
	return key, p.SrcIP, 0, p.DstIP, 0
}

func initialState(p *dissect.Packet) string {
	if p.TCP != nil {
		if p.TCP.Flags&0x02 != 0 {
			return "SYN_SENT"
		}
		return "ESTABLISHED"
	}
	if p.DNS != nil {
		return "QUERY"
	}
	return "ACTIVE"
}

func protoRank(proto string) int {
	switch proto {
	case "WS":
		return 5
	case "HTTP", "TLS", "DNS", "SSH", "SYSLOG":
		return 4
	case "TCP", "UDP", "ICMP", "ICMPv6":
		return 3
	case "ARP":
		return 2
	default:
		return 1
	}
}

func seqLessThan(a, b uint32) bool {
	return int32(a-b) < 0
}

func seqGreaterThan(a, b uint32) bool {
	return int32(a-b) > 0
}

func printableUTF8OrASCII(b []byte, limit int) string {
	if len(b) > limit {
		b = b[:limit]
	}
	// Check printable ratio
	printable := 0
	for _, c := range b {
		if (c >= 32 && c < 127) || c == '\n' || c == '\r' || c == '\t' || c >= 0x80 {
			printable++
		}
	}
	if len(b) > 0 && float64(printable)/float64(len(b)) >= 0.72 {
		out := make([]byte, 0, len(b))
		for _, c := range b {
			if c == 0 {
				continue
			}
			if c < 32 && c != '\n' && c != '\r' && c != '\t' {
				out = append(out, '.')
			} else {
				out = append(out, c)
			}
		}
		return string(out)
	}
	out := make([]byte, len(b))
	for i, c := range b {
		if (c >= 32 && c < 127) || c == '\n' || c == '\r' || c == '\t' {
			out[i] = c
		} else {
			out[i] = '.'
		}
	}
	return string(out)
}

func formatCompactHex(b []byte, limit int) string {
	if len(b) > limit {
		b = b[:limit]
	}
	const hexChars = "0123456789abcdef"
	out := make([]byte, 0, len(b)*3)
	for i, v := range b {
		if i > 0 {
			out = append(out, ' ')
		}
		out = append(out, hexChars[v>>4], hexChars[v&0x0f])
	}
	return string(out)
}
