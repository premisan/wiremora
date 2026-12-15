package dissect

import "time"

// Field represents a single dissected protocol field with its byte range in the raw frame.
type Field struct {
	Name   string  `json:"name"`
	Value  string  `json:"value"`
	Offset int     `json:"offset"`
	Length int     `json:"length"`
	Children []Field `json:"children,omitempty"`
}

// Layer represents a protocol layer (e.g., Ethernet, IPv4, TCP, HTTP) with its byte span.
type Layer struct {
	Name    string  `json:"name"`
	Summary string  `json:"summary"`
	Offset  int     `json:"offset"`
	Length  int     `json:"length"`
	Fields  []Field `json:"fields"`
}

// TCPMeta captures structured TCP header details for session tracking & filtering.
type TCPMeta struct {
	SrcPort       uint16 `json:"srcPort"`
	DstPort       uint16 `json:"dstPort"`
	Seq           uint32 `json:"seq"`
	Ack           uint32 `json:"ack"`
	RelSeq        uint32 `json:"relSeq"`
	RelAck        uint32 `json:"relAck"`
	Flags         uint8  `json:"flags"`
	FlagStr       string `json:"flagStr"`
	Window        uint16 `json:"window"`
	PayloadLen    int    `json:"payloadLen"`
	IsRetrans     bool   `json:"isRetrans,omitempty"`
	IsKeepAlive   bool   `json:"isKeepAlive,omitempty"`
	IsZeroWindow  bool   `json:"isZeroWindow,omitempty"`
	IsOutOfOrder  bool   `json:"isOutOfOrder,omitempty"`
}

// HTTPMeta holds parsed HTTP/1.x request or response summary.
type HTTPMeta struct {
	IsRequest        bool              `json:"isRequest"`
	Method           string            `json:"method,omitempty"`
	URI              string            `json:"uri,omitempty"`
	Version          string            `json:"version,omitempty"`
	StatusCode       int               `json:"statusCode,omitempty"`
	StatusText       string            `json:"statusText,omitempty"`
	Host             string            `json:"host,omitempty"`
	ContentType      string            `json:"contentType,omitempty"`
	ContentEncoding  string            `json:"contentEncoding,omitempty"`
	TransferEncoding string            `json:"transferEncoding,omitempty"`
	Headers          map[string]string `json:"headers,omitempty"`
	BodyOffset       int               `json:"bodyOffset,omitempty"`
	BodyPreview      string            `json:"bodyPreview,omitempty"`
	BodyDecoded      bool              `json:"bodyDecoded,omitempty"`
	DecodedBodyLen   int               `json:"decodedBodyLen,omitempty"`
}

// DNSMeta holds parsed DNS message summary.
type DNSMeta struct {
	TxID       uint16   `json:"txId"`
	IsResponse bool     `json:"isResponse"`
	RCode      uint8    `json:"rcode"`
	RCodeName  string   `json:"rcodeName"`
	Questions  []string `json:"questions,omitempty"`
	Answers    []string `json:"answers,omitempty"`
}

// TLSMeta holds parsed TLS record/handshake summary.
type TLSMeta struct {
	RecordType    string `json:"recordType"`
	Version       string `json:"version"`
	HandshakeType string `json:"handshakeType,omitempty"`
	SNI           string `json:"sni,omitempty"`
	CipherSuite   string `json:"cipherSuite,omitempty"`
}

// Packet is the fully dissected representation of a captured frame.
type Packet struct {
	ID            int       `json:"id"`
	Timestamp     time.Time `json:"timestamp"`
	RelTimeSec    float64   `json:"relTimeSec"`
	DeltaMs       float64   `json:"deltaMs"`
	CaptureLen    int       `json:"captureLen"`
	OriginalLen   int       `json:"originalLen"`
	LinkType      uint32    `json:"linkType"`
	SrcIP         string    `json:"srcIp"`
	DstIP         string    `json:"dstIp"`
	SrcPort       uint16    `json:"srcPort,omitempty"`
	DstPort       uint16    `json:"dstPort,omitempty"`
	SrcMAC        string    `json:"srcMac,omitempty"`
	DstMAC        string    `json:"dstMac,omitempty"`
	Transport     string    `json:"transport,omitempty"` // TCP, UDP, ICMP, ARP, etc.
	Protocol      string    `json:"protocol"`            // Highest-level protocol (HTTP, TLS, DNS, WS, TCP, ...)
	Info          string    `json:"info"`
	SessionID     int       `json:"sessionId,omitempty"`
	SessionColor  string    `json:"sessionColor,omitempty"`
	Direction     string    `json:"direction,omitempty"`    // "c2s" or "s2c"
	SessionPhase  string    `json:"sessionPhase,omitempty"` // HANDSHAKE, ESTABLISHED, DATA, CLOSING, CLOSED, RESET, REQ, RES
	RelatedPacket int       `json:"relatedPacket,omitempty"` // Explicitly paired packet (HTTP Req<->Res, DNS Query<->Ans, ICMP, ARP, Retrans)
	RelationType  string    `json:"relationType,omitempty"`  // HTTP_REQ, HTTP_RES, DNS_QUERY, DNS_ANSWER, ICMP_REQ, ICMP_REPLY, ARP_REQ, ARP_REPLY, RETRANS_OF
	Marked        bool      `json:"marked,omitempty"`
	MarkNote      string    `json:"markNote,omitempty"`
	Anomalies     []string  `json:"anomalies,omitempty"`     // RETRANSMISSION, RST, HTTP_ERROR, DNS_ERROR, ZERO_WINDOW
	PayloadOffset int       `json:"payloadOffset"`
	PayloadLen    int       `json:"payloadLen"`
	PayloadText   string    `json:"payloadText,omitempty"`
	Layers        []Layer   `json:"layers"`
	TCP           *TCPMeta  `json:"tcp,omitempty"`
	HTTP          *HTTPMeta `json:"http,omitempty"`
	DNS           *DNSMeta  `json:"dns,omitempty"`
	TLS           *TLSMeta  `json:"tls,omitempty"`
	Raw           []byte    `json:"-"`
}

// PacketSummary is a lightweight projection for the packet table list API.
type PacketSummary struct {
	ID            int       `json:"id"`
	Timestamp     time.Time `json:"timestamp"`
	RelTimeSec    float64   `json:"relTimeSec"`
	DeltaMs       float64   `json:"deltaMs"`
	Length        int       `json:"length"`
	SrcIP         string    `json:"srcIp"`
	DstIP         string    `json:"dstIp"`
	SrcPort       uint16    `json:"srcPort,omitempty"`
	DstPort       uint16    `json:"dstPort,omitempty"`
	Transport     string    `json:"transport,omitempty"`
	Protocol      string    `json:"protocol"`
	Info          string    `json:"info"`
	SessionID     int       `json:"sessionId,omitempty"`
	SessionColor  string    `json:"sessionColor,omitempty"`
	Direction     string    `json:"direction,omitempty"`
	SessionPhase  string    `json:"sessionPhase,omitempty"`
	RelatedPacket int       `json:"relatedPacket,omitempty"`
	RelationType  string    `json:"relationType,omitempty"`
	Marked        bool      `json:"marked,omitempty"`
	MarkNote      string    `json:"markNote,omitempty"`
	Anomalies     []string  `json:"anomalies,omitempty"`
	TCPFlags      string    `json:"tcpFlags,omitempty"`
	PayloadLen    int       `json:"payloadLen"`
}

// Summary creates a compact PacketSummary from a full Packet.
func (p *Packet) Summary() PacketSummary {
	var flags string
	if p.TCP != nil {
		flags = p.TCP.FlagStr
	}
	return PacketSummary{
		ID:            p.ID,
		Timestamp:     p.Timestamp,
		RelTimeSec:    p.RelTimeSec,
		DeltaMs:       p.DeltaMs,
		Length:        p.OriginalLen,
		SrcIP:         p.SrcIP,
		DstIP:         p.DstIP,
		SrcPort:       p.SrcPort,
		DstPort:       p.DstPort,
		Transport:     p.Transport,
		Protocol:      p.Protocol,
		Info:          p.Info,
		SessionID:     p.SessionID,
		SessionColor:  p.SessionColor,
		Direction:     p.Direction,
		SessionPhase:  p.SessionPhase,
		RelatedPacket: p.RelatedPacket,
		RelationType:  p.RelationType,
		Marked:        p.Marked,
		MarkNote:      p.MarkNote,
		Anomalies:     p.Anomalies,
		TCPFlags:      flags,
		PayloadLen:    p.PayloadLen,
	}
}
