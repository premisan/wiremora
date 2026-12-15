package dissect

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"io"
	"strconv"
	"strings"
)

const defaultMaxDecodedHTTPBytes = 256 * 1024

// IsHTTPMessageStart reports whether payload begins with an HTTP/1.x request or response line.
func IsHTTPMessageStart(payload []byte) bool {
	if bytes.HasPrefix(payload, []byte("HTTP/1.")) {
		return true
	}
	for _, m := range httpMethods {
		if bytes.HasPrefix(payload, []byte(m)) {
			return true
		}
	}
	return false
}

// DecodeHTTPBody decodes HTTP Transfer-Encoding (chunked) and Content-Encoding (gzip, x-gzip, deflate)
// into plain bytes, capped at maxBytes to prevent decompression bombs.
// Returns (decodedBytes, appliedEncodingLabel, ok).
func DecodeHTTPBody(body []byte, contentEncoding, transferEncoding string, maxBytes int) ([]byte, string, bool) {
	if len(body) == 0 {
		return nil, "", false
	}
	if maxBytes <= 0 {
		maxBytes = defaultMaxDecodedHTTPBytes
	}

	cur := body
	var applied []string

	if hasEncodingToken(transferEncoding, "chunked") {
		if unchunked, ok := decodeChunkedBody(cur, maxBytes); ok {
			cur = unchunked
			applied = append(applied, "chunked")
		} else {
			return nil, "", false
		}
	}

	if strings.TrimSpace(contentEncoding) != "" {
		tokens := splitEncodingTokens(contentEncoding)
		// HTTP applies encodings in order, so decode in reverse order.
		for i := len(tokens) - 1; i >= 0; i-- {
			enc := tokens[i]
			switch enc {
			case "", "identity":
				continue
			case "gzip", "x-gzip":
				out, ok := decompressGzip(cur, maxBytes)
				if !ok {
					if len(applied) > 0 {
						return cur, strings.Join(applied, "+"), true
					}
					return nil, "", false
				}
				cur = out
				applied = append(applied, "gzip")
			case "deflate":
				out, ok := decompressDeflate(cur, maxBytes)
				if !ok {
					if len(applied) > 0 {
						return cur, strings.Join(applied, "+"), true
					}
					return nil, "", false
				}
				cur = out
				applied = append(applied, "deflate")
			default:
				// Unsupported encoding (e.g. br, zstd): stop decoding further layers.
				if len(applied) > 0 {
					return cur, strings.Join(applied, "+"), true
				}
				return nil, "", false
			}
		}
	}

	if len(applied) == 0 {
		return nil, "", false
	}
	return cur, strings.Join(applied, "+"), true
}

func splitEncodingTokens(headerVal string) []string {
	parts := strings.Split(headerVal, ",")
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		tok := strings.ToLower(strings.TrimSpace(p))
		if tok != "" {
			out = append(out, tok)
		}
	}
	return out
}

func hasEncodingToken(headerVal, target string) bool {
	for _, tok := range splitEncodingTokens(headerVal) {
		if tok == target {
			return true
		}
	}
	return false
}

// decodeChunkedBody decodes an HTTP/1.1 chunked transfer-encoded body.
// If the stream is truncated mid-chunk, any already-decoded complete or partial bytes are preserved.
func decodeChunkedBody(data []byte, maxBytes int) ([]byte, bool) {
	var out bytes.Buffer
	pos := 0
	decodedAny := false

	for pos < len(data) && out.Len() < maxBytes {
		lineEnd := bytes.Index(data[pos:], []byte("\r\n"))
		if lineEnd < 0 {
			break
		}
		sizeLine := strings.TrimSpace(string(data[pos : pos+lineEnd]))
		if semi := strings.IndexByte(sizeLine, ';'); semi >= 0 {
			sizeLine = strings.TrimSpace(sizeLine[:semi])
		}
		if sizeLine == "" {
			return nil, false
		}
		chunkSize, err := strconv.ParseInt(sizeLine, 16, 64)
		if err != nil || chunkSize < 0 {
			if decodedAny {
				return out.Bytes(), true
			}
			return nil, false
		}
		pos += lineEnd + 2
		if chunkSize == 0 {
			decodedAny = true
			break
		}

		avail := len(data) - pos
		if avail <= 0 {
			break
		}
		toRead := int(chunkSize)
		if toRead > avail {
			toRead = avail
		}
		remainingCap := maxBytes - out.Len()
		if toRead > remainingCap {
			toRead = remainingCap
		}
		out.Write(data[pos : pos+toRead])
		decodedAny = true
		pos += toRead

		// Consume trailing CRLF after chunk payload if present.
		if pos+2 <= len(data) && data[pos] == '\r' && data[pos+1] == '\n' {
			pos += 2
		} else if toRead < int(chunkSize) {
			// Truncated chunk; stop gracefully with what we decoded so far.
			break
		}
	}

	if !decodedAny {
		return nil, false
	}
	return out.Bytes(), true
}

func decompressGzip(data []byte, maxBytes int) ([]byte, bool) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return nil, false
	}
	gr, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, false
	}
	defer gr.Close()

	out, err := io.ReadAll(io.LimitReader(gr, int64(maxBytes)))
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		if len(out) == 0 {
			return nil, false
		}
	}
	if len(out) == 0 && err != nil {
		return nil, false
	}
	return out, true
}

func decompressDeflate(data []byte, maxBytes int) ([]byte, bool) {
	// RFC 9110 deflate uses zlib wrapper; try zlib first, then fall back to raw DEFLATE.
	if zr, err := zlib.NewReader(bytes.NewReader(data)); err == nil {
		out, readErr := io.ReadAll(io.LimitReader(zr, int64(maxBytes)))
		_ = zr.Close()
		if len(out) > 0 || readErr == nil {
			return out, true
		}
	}

	fr := flate.NewReader(bytes.NewReader(data))
	defer fr.Close()
	out, err := io.ReadAll(io.LimitReader(fr, int64(maxBytes)))
	if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
		if len(out) == 0 {
			return nil, false
		}
	}
	if len(out) == 0 {
		return nil, false
	}
	return out, true
}
