package search

import (
	"bytes"
	"encoding/hex"
	"fmt"
	"regexp"
	"strings"

	"github.com/premisan/wireremora/internal/dissect"
)

// Mode selects how the query is matched against packets.
type Mode string

const (
	ModeText  Mode = "text"
	ModeRegex Mode = "regex"
	ModeHex   Mode = "hex"
)

// Span marks an exact byte offset and length inside the raw packet frame.
type Span struct {
	Offset int `json:"offset"`
	Length int `json:"length"`
}

// Hit represents a packet matching a search query, with byte spans & preview snippets.
type Hit struct {
	PacketID     int    `json:"packetId"`
	SessionID    int    `json:"sessionId,omitempty"`
	SessionColor string `json:"sessionColor,omitempty"`
	Protocol     string `json:"protocol"`
	SrcIP        string `json:"srcIp"`
	DstIP        string `json:"dstIp"`
	Info         string `json:"info"`
	Marked       bool   `json:"marked,omitempty"`
	MarkNote     string `json:"markNote,omitempty"`
	Location     string `json:"location"` // "payload", "raw", "decoded", "info"
	MatchCount   int    `json:"matchCount"`
	Snippet      string `json:"snippet"`
	Spans        []Span `json:"spans,omitempty"`
}

// Query specifies a packet message/payload search request.
type Query struct {
	Pattern       string
	Mode          Mode
	CaseSensitive bool
	Scope         string // "all" (default), "payload", "decoded"
	Limit         int
	ReadRaw       func(packetID int) []byte // Optional lazy disk-backed raw loader when Packet.Raw is nil
}

// Execute runs the search across packets and returns matching Hits.
func Execute(packets []*dissect.Packet, q Query) ([]Hit, error) {
	pat := strings.TrimSpace(q.Pattern)
	if pat == "" {
		return nil, nil
	}
	if q.Mode == "" {
		q.Mode = ModeText
	}
	if q.Limit <= 0 {
		q.Limit = 500
	}

	var re *regexp.Regexp
	var hexNeedle []byte
	var err error

	switch q.Mode {
	case ModeRegex:
		expr := pat
		if !q.CaseSensitive && !strings.HasPrefix(expr, "(?i)") {
			expr = "(?i)" + expr
		}
		re, err = regexp.Compile(expr)
		if err != nil {
			return nil, fmt.Errorf("invalid regex: %w", err)
		}
	case ModeHex:
		cleaned := strings.NewReplacer(" ", "", ":", "", "-", "", "0x", "", "\t", "", "\n", "").Replace(pat)
		hexNeedle, err = hex.DecodeString(cleaned)
		if err != nil || len(hexNeedle) == 0 {
			return nil, fmt.Errorf("invalid hex pattern %q", pat)
		}
	case ModeText:
		// handled directly
	default:
		return nil, fmt.Errorf("unsupported search mode %q", q.Mode)
	}

	var hits []Hit
	for _, p := range packets {
		hit := matchPacket(p, q, pat, re, hexNeedle)
		if hit != nil {
			hits = append(hits, *hit)
			if len(hits) >= q.Limit {
				break
			}
		}
	}
	return hits, nil
}

func matchPacket(p *dissect.Packet, q Query, pat string, re *regexp.Regexp, hexNeedle []byte) *Hit {
	// Fast skip when searching payload only and packet carries no payload
	if q.Scope == "payload" && p.PayloadLen <= 0 {
		return nil
	}

	raw := p.Raw
	if raw == nil && q.ReadRaw != nil {
		raw = q.ReadRaw(p.ID)
	}
	searchBytes := raw
	baseOffset := 0
	if q.Scope == "payload" && p.PayloadOffset >= 0 && p.PayloadOffset <= len(raw) {
		searchBytes = raw[p.PayloadOffset:]
		baseOffset = p.PayloadOffset
	}

	var spans []Span
	location := "payload"
	snippet := ""

	switch q.Mode {
	case ModeHex:
		spans = findAllBytes(searchBytes, hexNeedle, baseOffset, 32)
		if len(spans) == 0 {
			return nil
		}
		if spans[0].Offset < p.PayloadOffset {
			location = "raw"
		}
		snippet = hexSnippet(raw, spans[0].Offset, spans[0].Length)

	case ModeRegex:
		locs := re.FindAllIndex(searchBytes, 32)
		for _, loc := range locs {
			spans = append(spans, Span{Offset: baseOffset + loc[0], Length: loc[1] - loc[0]})
		}
		if len(spans) > 0 {
			if spans[0].Offset < p.PayloadOffset {
				location = "raw"
			}
			snippet = textSnippet(raw, spans[0].Offset, spans[0].Length)
		} else if q.Scope != "payload" {
			// Also match decoded payload text or info (e.g., WebSocket unmasked text / DNS names / Info)
			if loc := re.FindStringIndex(p.PayloadText); loc != nil {
				location = "decoded"
				snippet = stringSnippet(p.PayloadText, loc[0], loc[1]-loc[0])
			} else if loc := re.FindStringIndex(p.Info); loc != nil {
				location = "info"
				snippet = stringSnippet(p.Info, loc[0], loc[1]-loc[0])
			} else {
				return nil
			}
		} else {
			return nil
		}

	case ModeText:
		needle := []byte(pat)
		if q.CaseSensitive {
			spans = findAllBytes(searchBytes, needle, baseOffset, 32)
		} else {
			spans = findAllBytesFold(searchBytes, needle, baseOffset, 32)
		}
		if len(spans) > 0 {
			if spans[0].Offset < p.PayloadOffset {
				location = "raw"
			}
			snippet = textSnippet(raw, spans[0].Offset, spans[0].Length)
		} else if q.Scope != "payload" {
			idx := findStringIndex(p.PayloadText, pat, q.CaseSensitive)
			if idx >= 0 {
				location = "decoded"
				snippet = stringSnippet(p.PayloadText, idx, len(pat))
			} else if idx := findStringIndex(p.Info, pat, q.CaseSensitive); idx >= 0 {
				location = "info"
				snippet = stringSnippet(p.Info, idx, len(pat))
			} else {
				return nil
			}
		} else {
			return nil
		}
	}

	count := len(spans)
	if count == 0 {
		count = 1
	}
	return &Hit{
		PacketID:     p.ID,
		SessionID:    p.SessionID,
		SessionColor: p.SessionColor,
		Protocol:     p.Protocol,
		SrcIP:        p.SrcIP,
		DstIP:        p.DstIP,
		Info:         p.Info,
		Marked:       p.Marked,
		MarkNote:     p.MarkNote,
		Location:     location,
		MatchCount:   count,
		Snippet:      snippet,
		Spans:        spans,
	}
}

func findAllBytes(haystack, needle []byte, baseOffset, limit int) []Span {
	if len(needle) == 0 || len(haystack) < len(needle) {
		return nil
	}
	var out []Span
	start := 0
	for len(out) < limit && start <= len(haystack)-len(needle) {
		idx := bytes.Index(haystack[start:], needle)
		if idx < 0 {
			break
		}
		out = append(out, Span{Offset: baseOffset + start + idx, Length: len(needle)})
		start += idx + max(1, len(needle))
	}
	return out
}

func asciiLowerByte(b byte) byte {
	if b >= 'A' && b <= 'Z' {
		return b + ('a' - 'A')
	}
	return b
}

// findAllBytesFold performs zero-allocation, byte-offset-preserving case-insensitive matching.
// Unlike bytes.ToLower, it never decodes UTF-8 or expands invalid binary bytes into 3-byte U+FFFD,
// keeping every returned Span offset strictly within haystack bounds.
func findAllBytesFold(haystack, needle []byte, baseOffset, limit int) []Span {
	nLen := len(needle)
	if nLen == 0 || len(haystack) < nLen || limit <= 0 {
		return nil
	}
	lowNeedle := make([]byte, nLen)
	for i, b := range needle {
		lowNeedle[i] = asciiLowerByte(b)
	}
	firstLow := lowNeedle[0]
	firstUp := firstLow
	if firstLow >= 'a' && firstLow <= 'z' {
		firstUp = firstLow - ('a' - 'A')
	}

	var out []Span
	maxStart := len(haystack) - nLen
	for i := 0; i <= maxStart && len(out) < limit; i++ {
		b0 := haystack[i]
		if b0 != firstLow && b0 != firstUp {
			continue
		}
		matched := true
		for j := 1; j < nLen; j++ {
			if asciiLowerByte(haystack[i+j]) != lowNeedle[j] {
				matched = false
				break
			}
		}
		if matched {
			out = append(out, Span{Offset: baseOffset + i, Length: nLen})
			i += nLen - 1
		}
	}
	return out
}

func findStringIndex(s, sub string, caseSensitive bool) int {
	if sub == "" || len(s) < len(sub) {
		return -1
	}
	if caseSensitive {
		return strings.Index(s, sub)
	}
	spans := findAllBytesFold([]byte(s), []byte(sub), 0, 1)
	if len(spans) > 0 {
		return spans[0].Offset
	}
	return -1
}

func textSnippet(raw []byte, off, length int) string {
	if len(raw) == 0 {
		return ""
	}
	if off < 0 {
		off = 0
	}
	if off > len(raw) {
		off = len(raw)
	}
	if length < 0 {
		length = 0
	}
	start := max(0, off-32)
	end := min(len(raw), off+length+48)
	if end < start {
		end = start
	}
	out := make([]byte, 0, end-start)
	for _, b := range raw[start:end] {
		if b >= 32 && b < 127 {
			out = append(out, b)
		} else if b == '\n' || b == '\r' || b == '\t' {
			out = append(out, ' ')
		} else {
			out = append(out, '.')
		}
	}
	prefix := ""
	suffix := ""
	if start > 0 {
		prefix = "…"
	}
	if end < len(raw) {
		suffix = "…"
	}
	return prefix + string(out) + suffix
}

func stringSnippet(s string, idx, length int) string {
	if len(s) == 0 {
		return ""
	}
	if idx < 0 {
		idx = 0
	}
	if idx > len(s) {
		idx = len(s)
	}
	if length < 0 {
		length = 0
	}
	start := max(0, idx-32)
	end := min(len(s), idx+length+48)
	if end < start {
		end = start
	}
	res := strings.ReplaceAll(strings.ReplaceAll(s[start:end], "\r\n", " "), "\n", " ")
	if start > 0 {
		res = "…" + res
	}
	if end < len(s) {
		res += "…"
	}
	return res
}

func hexSnippet(raw []byte, off, length int) string {
	if len(raw) == 0 {
		return ""
	}
	if off < 0 {
		off = 0
	}
	if off > len(raw) {
		off = len(raw)
	}
	if length < 0 {
		length = 0
	}
	start := max(0, off-4)
	end := min(len(raw), off+length+8)
	if end < start {
		end = start
	}
	var parts []string
	for i := start; i < end; i++ {
		if i == off {
			parts = append(parts, fmt.Sprintf("[%02x", raw[i]))
		} else if i == off+length-1 {
			parts = append(parts, fmt.Sprintf("%02x]", raw[i]))
		} else {
			parts = append(parts, fmt.Sprintf("%02x", raw[i]))
		}
	}
	if length == 1 && off >= start && off < end {
		// handle single byte bracket
		parts[off-start] = fmt.Sprintf("[%02x]", raw[off])
	}
	return strings.Join(parts, " ")
}
