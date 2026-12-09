package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/premisan/wireremora/internal/pcapio"
	"github.com/premisan/wireremora/internal/server"
	"github.com/premisan/wireremora/internal/store"
	"github.com/premisan/wireremora/internal/webui"
)

func doReq(h http.Handler, method, target string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestServerEndpoints(t *testing.T) {
	st := store.New(10000)
	h := server.New(st, webui.FS()).Handler()

	// 0. Embedded Web UI index.html served cleanly
	rec := doReq(h, http.MethodGet, "/", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "WireRemora") {
		t.Fatalf("GET / failed to serve embedded UI: status=%d", rec.Code)
	}

	// 1. Upload test PCAP
	var sampleBuf bytes.Buffer
	if err := pcapio.WritePCAP(&sampleBuf, pcapio.LinkTypeEthernet, pcapio.GenerateTestPackets()); err != nil {
		t.Fatalf("WritePCAP failed: %v", err)
	}
	rec = doReq(h, http.MethodPost, "/api/upload?name=sample.pcap", sampleBuf.Bytes())
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/upload failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 2. Query Packets with filter
	rec = doReq(h, http.MethodGet, "/api/packets?filter=http", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/packets?filter=http failed: status=%d", rec.Code)
	}
	var pktRes struct {
		Total   int `json:"total"`
		Matched int `json:"matched"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &pktRes); err != nil {
		t.Fatalf("decode packets failed: %v", err)
	}
	if pktRes.Total < 30 || pktRes.Matched < 4 {
		t.Fatalf("unexpected packet counts: %+v", pktRes)
	}

	// 3. Get Packet Detail & Mark Packet
	rec = doReq(h, http.MethodGet, "/api/packets/1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/packets/1 failed: status=%d", rec.Code)
	}
	rec = doReq(h, http.MethodPost, "/api/packets/1/mark", []byte(`{"marked":true,"note":"handshake start"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/packets/1/mark failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(h, http.MethodGet, "/api/packets?filter=marked", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/packets?filter=marked failed: status=%d", rec.Code)
	}
	var markRes struct {
		Matched int `json:"matched"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &markRes)
	if markRes.Matched != 1 {
		t.Fatalf("expected 1 marked packet, got %d", markRes.Matched)
	}

	// 4. Get Sessions & Session Detail
	rec = doReq(h, http.MethodGet, "/api/sessions", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/sessions failed: status=%d", rec.Code)
	}
	var sessRes struct {
		Total int `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sessRes)
	if sessRes.Total < 8 {
		t.Fatalf("expected >= 8 sessions, got %d", sessRes.Total)
	}

	rec = doReq(h, http.MethodGet, "/api/sessions/5", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/sessions/5 failed: status=%d", rec.Code)
	}

	// 5. Search payloads
	rec = doReq(h, http.MethodGet, "/api/search?q=database_timeout&mode=text", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/search failed: status=%d", rec.Code)
	}
	var searchRes struct {
		Total int `json:"total"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &searchRes)
	if searchRes.Total < 3 {
		t.Fatalf("expected >= 3 search hits, got %d", searchRes.Total)
	}

	// 6. Analytics
	rec = doReq(h, http.MethodGet, "/api/analytics", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/analytics failed: status=%d", rec.Code)
	}

	// 7. Export PCAP & Re-Upload
	rec = doReq(h, http.MethodGet, "/api/export.pcap", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/export.pcap failed: status=%d", rec.Code)
	}
	exported := rec.Body.Bytes()
	if _, err := pcapio.NewReader(bytes.NewReader(exported)); err != nil {
		t.Fatalf("exported pcap is invalid: %v", err)
	}

	rec = doReq(h, http.MethodPost, "/api/upload?name=reupload.pcap", exported)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/upload failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 8. Export PCAPNG with markers & notes, re-upload, and verify restoration
	rec = doReq(h, http.MethodPost, "/api/packets/1/mark", []byte(`{"marked":true,"note":"타임아웃 시작점"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("mark pkt 1 failed: %d", rec.Code)
	}
	rec = doReq(h, http.MethodPost, "/api/packets/2/mark", []byte(`{"marked":true}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("mark pkt 2 failed: %d", rec.Code)
	}

	rec = doReq(h, http.MethodGet, "/api/export.pcapng?filename=saved-2026.pcapng", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/export.pcapng failed: status=%d", rec.Code)
	}
	if cd := rec.Header().Get("Content-Disposition"); !strings.Contains(cd, "saved-2026.pcapng") {
		t.Fatalf("unexpected Content-Disposition: %q", cd)
	}
	exportedNG := rec.Body.Bytes()

	rec = doReq(h, http.MethodPost, "/api/upload?name=saved-2026.pcapng", exportedNG)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/upload pcapng failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	rec = doReq(h, http.MethodGet, "/api/packets/1", nil)
	var pkt1 struct {
		Marked   bool   `json:"marked"`
		MarkNote string `json:"markNote"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pkt1)
	if !pkt1.Marked || pkt1.MarkNote != "타임아웃 시작점" {
		t.Fatalf("expected pkt 1 marker+note restored, got %+v", pkt1)
	}

	rec = doReq(h, http.MethodGet, "/api/packets/2", nil)
	var pkt2 struct {
		Marked   bool   `json:"marked"`
		MarkNote string `json:"markNote"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pkt2)
	if !pkt2.Marked || pkt2.MarkNote != "" {
		t.Fatalf("expected pkt 2 marker without note restored, got %+v", pkt2)
	}

	rec = doReq(h, http.MethodGet, "/api/packets/3", nil)
	var pkt3 struct {
		Marked bool `json:"marked"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pkt3)
	if pkt3.Marked {
		t.Fatalf("expected pkt 3 unmarked after pcapng restore")
	}
}
