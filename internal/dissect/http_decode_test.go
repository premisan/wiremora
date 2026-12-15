package dissect

import (
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"fmt"
	"strings"
	"testing"
)

func gzipBytes(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	if _, err := zw.Write(plain); err != nil {
		t.Fatalf("gzip write failed: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("gzip close failed: %v", err)
	}
	return buf.Bytes()
}

func zlibBytes(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(plain); err != nil {
		t.Fatalf("zlib write failed: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("zlib close failed: %v", err)
	}
	return buf.Bytes()
}

func rawFlateBytes(t *testing.T, plain []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	fw, err := flate.NewWriter(&buf, flate.DefaultCompression)
	if err != nil {
		t.Fatalf("flate new writer failed: %v", err)
	}
	if _, err := fw.Write(plain); err != nil {
		t.Fatalf("flate write failed: %v", err)
	}
	if err := fw.Close(); err != nil {
		t.Fatalf("flate close failed: %v", err)
	}
	return buf.Bytes()
}

func chunkedBytes(chunks ...[]byte) []byte {
	var buf bytes.Buffer
	for _, c := range chunks {
		fmt.Fprintf(&buf, "%x\r\n", len(c))
		buf.Write(c)
		buf.WriteString("\r\n")
	}
	buf.WriteString("0\r\n\r\n")
	return buf.Bytes()
}

func TestDecodeHTTPBody(t *testing.T) {
	sample := []byte(`{"event":"health_check","status":"ok","items":[1,2,3]}`)

	t.Run("gzip", func(t *testing.T) {
		gz := gzipBytes(t, sample)
		got, enc, ok := DecodeHTTPBody(gz, "gzip", "", 64*1024)
		if !ok || enc != "gzip" || !bytes.Equal(got, sample) {
			t.Fatalf("gzip decode mismatch: ok=%v enc=%q got=%q", ok, enc, string(got))
		}
	})

	t.Run("x-gzip", func(t *testing.T) {
		gz := gzipBytes(t, sample)
		got, enc, ok := DecodeHTTPBody(gz, "x-gzip", "", 64*1024)
		if !ok || enc != "gzip" || !bytes.Equal(got, sample) {
			t.Fatalf("x-gzip decode mismatch: ok=%v enc=%q got=%q", ok, enc, string(got))
		}
	})

	t.Run("deflate-zlib", func(t *testing.T) {
		zl := zlibBytes(t, sample)
		got, enc, ok := DecodeHTTPBody(zl, "deflate", "", 64*1024)
		if !ok || enc != "deflate" || !bytes.Equal(got, sample) {
			t.Fatalf("zlib deflate decode mismatch: ok=%v enc=%q got=%q", ok, enc, string(got))
		}
	})

	t.Run("deflate-raw", func(t *testing.T) {
		rf := rawFlateBytes(t, sample)
		got, enc, ok := DecodeHTTPBody(rf, "deflate", "", 64*1024)
		if !ok || enc != "deflate" || !bytes.Equal(got, sample) {
			t.Fatalf("raw deflate decode mismatch: ok=%v enc=%q got=%q", ok, enc, string(got))
		}
	})

	t.Run("chunked-and-gzip", func(t *testing.T) {
		gz := gzipBytes(t, sample)
		mid := len(gz) / 2
		ch := chunkedBytes(gz[:mid], gz[mid:])
		got, enc, ok := DecodeHTTPBody(ch, "gzip", "chunked", 64*1024)
		if !ok || enc != "chunked+gzip" || !bytes.Equal(got, sample) {
			t.Fatalf("chunked+gzip decode mismatch: ok=%v enc=%q got=%q", ok, enc, string(got))
		}
	})

	t.Run("unsupported-encoding", func(t *testing.T) {
		if _, _, ok := DecodeHTTPBody(sample, "br", "", 64*1024); ok {
			t.Fatalf("expected br to be unsupported")
		}
	})

	t.Run("maxBytes-cap", func(t *testing.T) {
		large := bytes.Repeat([]byte("A"), 10000)
		gz := gzipBytes(t, large)
		got, enc, ok := DecodeHTTPBody(gz, "gzip", "", 1024)
		if !ok || enc != "gzip" || len(got) != 1024 {
			t.Fatalf("expected capped 1024 bytes, got ok=%v enc=%q len=%d", ok, enc, len(got))
		}
	})
}

func TestTryDissectHTTPGzipBody(t *testing.T) {
	plain := `{"service":"demo","ok":true}`
	gz := gzipBytes(t, []byte(plain))

	var payload bytes.Buffer
	fmt.Fprintf(&payload, "POST /api/v1/events HTTP/1.1\r\nHost: demo.example.test\r\nContent-Encoding: gzip\r\nContent-Type: application/json\r\nContent-Length: %d\r\n\r\n", len(gz))
	payload.Write(gz)

	pkt := &Packet{}
	if !tryDissectHTTP(pkt, payload.Bytes(), 54, true) {
		t.Fatalf("expected tryDissectHTTP to return true")
	}
	if pkt.HTTP == nil || !pkt.HTTP.BodyDecoded {
		t.Fatalf("expected HTTP.BodyDecoded=true, got %+v", pkt.HTTP)
	}
	if pkt.HTTP.ContentEncoding != "gzip" {
		t.Fatalf("expected ContentEncoding=gzip, got %q", pkt.HTTP.ContentEncoding)
	}
	if pkt.HTTP.BodyPreview != plain {
		t.Fatalf("expected BodyPreview=%q, got %q", plain, pkt.HTTP.BodyPreview)
	}
	if !strings.Contains(pkt.PayloadText, plain) {
		t.Fatalf("expected PayloadText to include decoded plain body, got %q", pkt.PayloadText)
	}
}
