package session

import (
	"bytes"
	"strconv"
	"strings"

	"github.com/premisan/wiremora/internal/dissect"
)

const (
	maxHTTPReassembleBytes  = 2 * 1024 * 1024 // 2 MiB cap per reassembled HTTP message
	maxDecodedStreamTextLen = 131072          // 128 KiB text preview for decoded HTTP messages
	maxPlainStreamTextLen   = 65536           // 64 KiB text preview for plain reassembled HTTP messages
)

type httpStreamHeaders struct {
	headerEnd        int // index of "\r\n\r\n" (-1 if incomplete)
	contentLength    int // -1 if absent
	contentEncoding  string
	transferEncoding string
	isChunked        bool
	isRequest        bool
	method           string
	statusCode       int
}

func parseHTTPStreamHeaders(buf []byte) httpStreamHeaders {
	h := httpStreamHeaders{
		headerEnd:     -1,
		contentLength: -1,
	}
	idx := bytes.Index(buf, []byte("\r\n\r\n"))
	if idx < 0 {
		return h
	}
	h.headerEnd = idx
	lines := strings.Split(string(buf[:idx]), "\r\n")
	if len(lines) == 0 {
		return h
	}
	firstParts := strings.SplitN(lines[0], " ", 3)
	if len(firstParts) >= 2 {
		if strings.HasPrefix(firstParts[0], "HTTP/1.") {
			h.isRequest = false
			h.statusCode, _ = strconv.Atoi(firstParts[1])
		} else {
			h.isRequest = true
			h.method = firstParts[0]
		}
	}

	for _, line := range lines[1:] {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		key := strings.TrimSpace(k)
		val := strings.TrimSpace(v)
		switch {
		case strings.EqualFold(key, "Content-Length"):
			if n, err := strconv.Atoi(val); err == nil && n >= 0 {
				h.contentLength = n
			}
		case strings.EqualFold(key, "Content-Encoding"):
			if h.contentEncoding != "" {
				h.contentEncoding += ", " + val
			} else {
				h.contentEncoding = val
			}
		case strings.EqualFold(key, "Transfer-Encoding"):
			if h.transferEncoding != "" {
				h.transferEncoding += ", " + val
			} else {
				h.transferEncoding = val
			}
			for _, tok := range strings.Split(val, ",") {
				if strings.EqualFold(strings.TrimSpace(tok), "chunked") {
					h.isChunked = true
				}
			}
		}
	}
	return h
}

// isHTTPMessageComplete reports whether buf contains a complete HTTP/1.x message
// and returns the exact byte length of the complete message (if known).
func isHTTPMessageComplete(buf []byte, h httpStreamHeaders) (complete bool, msgLen int) {
	if h.headerEnd < 0 {
		return false, 0
	}
	bodyStart := h.headerEnd + 4
	body := buf[bodyStart:]

	if h.isChunked {
		if endOff, ok := findChunkedEndOffset(body); ok {
			return true, bodyStart + endOff
		}
		return false, 0
	}

	if h.contentLength >= 0 {
		if len(body) >= h.contentLength {
			return true, bodyStart + h.contentLength
		}
		return false, 0
	}

	// Responses that never carry a body (1xx, 204, 304)
	if !h.isRequest && ((h.statusCode >= 100 && h.statusCode < 200) || h.statusCode == 204 || h.statusCode == 304) {
		return true, bodyStart
	}

	// Requests without Content-Length or Transfer-Encoding have no body.
	if h.isRequest {
		return true, bodyStart
	}

	// Response without Content-Length or chunked: wait for more segments / EOF flush.
	return false, 0
}

// findChunkedEndOffset scans a chunked HTTP body and returns the byte offset immediately
// following the terminating chunk (and any trailers + final CRLF) if complete.
func findChunkedEndOffset(body []byte) (int, bool) {
	pos := 0
	for pos < len(body) {
		lineEnd := bytes.Index(body[pos:], []byte("\r\n"))
		if lineEnd < 0 {
			return 0, false
		}
		sizeLine := strings.TrimSpace(string(body[pos : pos+lineEnd]))
		if semi := strings.IndexByte(sizeLine, ';'); semi >= 0 {
			sizeLine = strings.TrimSpace(sizeLine[:semi])
		}
		chunkSize, err := strconv.ParseInt(sizeLine, 16, 64)
		if err != nil || chunkSize < 0 {
			return 0, false
		}
		pos += lineEnd + 2
		if chunkSize == 0 {
			// End of chunks: consume optional trailer headers up to empty line ("\r\n").
			if pos+2 <= len(body) && body[pos] == '\r' && body[pos+1] == '\n' {
				return pos + 2, true
			}
			trailerEnd := bytes.Index(body[pos:], []byte("\r\n\r\n"))
			if trailerEnd >= 0 {
				return pos + trailerEnd + 4, true
			}
			return 0, false
		}
		// Advance past chunk payload + trailing CRLF.
		next := pos + int(chunkSize) + 2
		if next > len(body) {
			return 0, false
		}
		pos = next
	}
	return 0, false
}

type pendingHTTPMsg struct {
	slotIdx   int
	firstPkt  *dissect.Packet
	packetIDs []int
	buf       []byte
	headers   httpStreamHeaders
	parsedHdr bool
}

// buildHTTPStreamChunks reassembles multi-packet HTTP/1.x messages per direction and decodes
// chunked / gzip / deflate bodies while preserving chronological packet order.
func buildHTTPStreamChunks(
	s *Session,
	packets []*dissect.Packet,
	readRaw func(int) []byte,
) []StreamChunk {
	var chunks []StreamChunk
	pending := map[string]*pendingHTTPMsg{}

	finalize := func(pm *pendingHTTPMsg) {
		if pm == nil {
			return
		}
		chunks[pm.slotIdx] = makeHTTPStreamChunk(pm.firstPkt, pm.packetIDs, pm.buf)
	}

	appendRawChunk := func(p *dissect.Packet, rawPayload []byte) {
		chunks = append(chunks, StreamChunk{
			PacketID:  p.ID,
			Timestamp: p.Timestamp,
			RelSec:    p.RelTimeSec,
			Direction: p.Direction,
			Protocol:  p.Protocol,
			Summary:   p.Info,
			Text:      printableUTF8OrASCII(rawPayload, 16384),
			Hex:       formatCompactHex(rawPayload, 2048),
			Size:      len(rawPayload),
		})
	}

	for _, pid := range s.PacketIDs {
		if pid < 1 || pid > len(packets) {
			continue
		}
		p := packets[pid-1]
		if p.PayloadLen <= 0 || (p.TCP != nil && p.TCP.IsRetrans) {
			continue
		}
		raw := p.Raw
		if raw == nil && readRaw != nil {
			raw = readRaw(p.ID)
		}
		if p.PayloadOffset < 0 || p.PayloadOffset+p.PayloadLen > len(raw) {
			continue
		}
		rawPayload := raw[p.PayloadOffset : p.PayloadOffset+p.PayloadLen]
		dir := p.Direction

		// Consume rawPayload; a single TCP segment may occasionally contain pipelined HTTP messages.
		remaining := rawPayload
		for len(remaining) > 0 {
			pm := pending[dir]
			if pm != nil {
				// If a brand-new HTTP message starts while a header-only/unknown-length message is pending,
				// flush the previous message first.
				if dissect.IsHTTPMessageStart(remaining) && pm.parsedHdr && pm.headers.contentLength < 0 && !pm.headers.isChunked {
					finalize(pm)
					delete(pending, dir)
					pm = nil
				}
			}

			if pm == nil {
				if !dissect.IsHTTPMessageStart(remaining) {
					appendRawChunk(p, remaining)
					break
				}
				slot := len(chunks)
				chunks = append(chunks, StreamChunk{})
				pm = &pendingHTTPMsg{
					slotIdx:   slot,
					firstPkt:  p,
					packetIDs: []int{p.ID},
					buf:       append([]byte(nil), remaining...),
				}
				pending[dir] = pm
				remaining = nil
			} else {
				if len(pm.buf)+len(remaining) > maxHTTPReassembleBytes {
					// Flush current buffer to enforce memory cap, then emit remainder raw.
					finalize(pm)
					delete(pending, dir)
					appendRawChunk(p, remaining)
					break
				}
				if len(pm.packetIDs) == 0 || pm.packetIDs[len(pm.packetIDs)-1] != p.ID {
					pm.packetIDs = append(pm.packetIDs, p.ID)
				}
				pm.buf = append(pm.buf, remaining...)
				remaining = nil
			}

			if !pm.parsedHdr {
				pm.headers = parseHTTPStreamHeaders(pm.buf)
				if pm.headers.headerEnd >= 0 {
					pm.parsedHdr = true
				}
			}

			if pm.parsedHdr {
				if done, msgLen := isHTTPMessageComplete(pm.buf, pm.headers); done {
					var leftover []byte
					if msgLen > 0 && msgLen < len(pm.buf) {
						leftover = append([]byte(nil), pm.buf[msgLen:]...)
						pm.buf = pm.buf[:msgLen]
					}
					finalize(pm)
					delete(pending, dir)
					remaining = leftover
				}
			}
		}
	}

	// Flush any incomplete HTTP messages remaining at capture EOF.
	for _, dir := range []string{"c2s", "s2c"} {
		if pm := pending[dir]; pm != nil {
			finalize(pm)
			delete(pending, dir)
		}
	}

	return chunks
}

func makeHTTPStreamChunk(firstPkt *dissect.Packet, packetIDs []int, rawMsg []byte) StreamChunk {
	chunk := StreamChunk{
		PacketID:  firstPkt.ID,
		Timestamp: firstPkt.Timestamp,
		RelSec:    firstPkt.RelTimeSec,
		Direction: firstPkt.Direction,
		Protocol:  firstPkt.Protocol,
		Summary:   firstPkt.Info,
		Hex:       formatCompactHex(rawMsg, 2048),
		Size:      len(rawMsg),
	}
	if len(packetIDs) > 1 {
		chunk.PacketIDs = packetIDs
	}

	h := parseHTTPStreamHeaders(rawMsg)
	if h.headerEnd >= 0 {
		hdrBytes := rawMsg[:h.headerEnd]
		bodyBytes := rawMsg[h.headerEnd+4:]
		if len(bodyBytes) > 0 && (h.contentEncoding != "" || h.isChunked) {
			if decodedBody, appliedEnc, ok := dissect.DecodeHTTPBody(bodyBytes, h.contentEncoding, h.transferEncoding, 256*1024); ok {
				bodyText := printableUTF8OrASCII(decodedBody, maxDecodedStreamTextLen)
				chunk.Text = string(hdrBytes) + "\r\n\r\n" + bodyText
				chunk.RawText = printableUTF8OrASCII(rawMsg, 16384)
				chunk.Decoded = true
				chunk.Encoding = appliedEnc
				chunk.DecodedSize = len(hdrBytes) + 4 + len(decodedBody)
				if chunk.Protocol == "TCP" {
					chunk.Protocol = "HTTP"
				}
				return chunk
			}
		}
	}

	chunk.Text = printableUTF8OrASCII(rawMsg, maxPlainStreamTextLen)
	return chunk
}

// isHTTPSession reports whether the session carries HTTP traffic.
func isHTTPSession(s *Session, packets []*dissect.Packet) bool {
	if s.Transport != "TCP" {
		return false
	}
	if s.Protocol == "HTTP" {
		return true
	}
	for _, pid := range s.PacketIDs {
		if pid >= 1 && pid <= len(packets) && packets[pid-1].HTTP != nil {
			return true
		}
	}
	return false
}
