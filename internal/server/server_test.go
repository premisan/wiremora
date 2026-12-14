package server_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/premisan/wiremora/internal/pcapio"
	"github.com/premisan/wiremora/internal/server"
	"github.com/premisan/wiremora/internal/store"
	"github.com/premisan/wiremora/internal/webui"
)

func doReq(h http.Handler, method, target string, body []byte) *httptest.ResponseRecorder {
	req := httptest.NewRequest(method, target, bytes.NewReader(body))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	return rec
}

func TestServerEndpoints(t *testing.T) {
	st := store.New(10000)
	defer st.Close()
	h := server.New(st, webui.FS()).Handler()

	// 0. Embedded Web UI index.html served cleanly
	rec := doReq(h, http.MethodGet, "/", nil)
	if rec.Code != http.StatusOK || !strings.Contains(rec.Body.String(), "Wiremora") {
		t.Fatalf("GET / failed to serve embedded UI: status=%d", rec.Code)
	}

	// 0b. Cross-origin from non-local site is blocked; removed /api/upload is not available
	badReq := httptest.NewRequest(http.MethodGet, "/api/status", nil)
	badReq.Header.Set("Origin", "https://evil.example")
	badRec := httptest.NewRecorder()
	h.ServeHTTP(badRec, badReq)
	if badRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for non-local Origin, got %d", badRec.Code)
	}

	// 1. Write sample PCAP to local temp file and open via POST /api/open
	tmpDir := t.TempDir()
	samplePath := filepath.Join(tmpDir, "sample.pcap")
	var sampleBuf bytes.Buffer
	if err := pcapio.WritePCAP(&sampleBuf, pcapio.LinkTypeEthernet, pcapio.GenerateTestPackets()); err != nil {
		t.Fatalf("WritePCAP failed: %v", err)
	}
	if err := os.WriteFile(samplePath, sampleBuf.Bytes(), 0o600); err != nil {
		t.Fatalf("WriteFile failed: %v", err)
	}

	openBody, _ := json.Marshal(map[string]string{"path": samplePath})
	rec = doReq(h, http.MethodPost, "/api/open", openBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/open failed: status=%d body=%s", rec.Code, rec.Body.String())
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

	// 3b. Locate packet endpoint
	rec = doReq(h, http.MethodGet, "/api/packets/locate?id=1&filter=marked", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/packets/locate failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var locRes struct {
		PacketID int  `json:"packetId"`
		Found    bool `json:"found"`
		Index    int  `json:"index"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &locRes)
	if !locRes.Found || locRes.Index != 0 || locRes.PacketID != 1 {
		t.Fatalf("unexpected locate response: %+v", locRes)
	}

	// 4. Get Sessions & Session Detail (paged)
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

	rec = doReq(h, http.MethodGet, "/api/sessions/5?eventOffset=0&eventLimit=2&chunkOffset=0&chunkLimit=2", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/sessions/5 failed: status=%d", rec.Code)
	}
	var sdetRes struct {
		TotalEvents int `json:"totalEvents"`
		Events      []any `json:"events"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &sdetRes)
	if sdetRes.TotalEvents == 0 || len(sdetRes.Events) > 2 {
		t.Fatalf("unexpected paged session detail: %+v", sdetRes)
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

	// 6. Analytics & Topology
	rec = doReq(h, http.MethodGet, "/api/analytics", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/analytics failed: status=%d", rec.Code)
	}

	rec = doReq(h, http.MethodGet, "/api/topology", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/topology failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var topoRes struct {
		TotalNodes int   `json:"totalNodes"`
		Nodes      []any `json:"nodes"`
		Edges      []any `json:"edges"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &topoRes); err != nil {
		t.Fatalf("decode topology failed: %v", err)
	}
	if topoRes.TotalNodes < 6 || len(topoRes.Nodes) < 6 || len(topoRes.Edges) < 5 {
		t.Fatalf("unexpected topology response: %+v", topoRes)
	}

	rec = doReq(h, http.MethodGet, "/api/topology?protocol=HTTP&maxNodes=5", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/topology filtered failed: status=%d", rec.Code)
	}

	// 7. Export PCAP & Re-open directly from local disk
	rec = doReq(h, http.MethodGet, "/api/export.pcap", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/export.pcap failed: status=%d", rec.Code)
	}
	exported := rec.Body.Bytes()
	if _, err := pcapio.NewReader(bytes.NewReader(exported)); err != nil {
		t.Fatalf("exported pcap is invalid: %v", err)
	}

	reopenPath := filepath.Join(tmpDir, "reopen.pcap")
	if err := os.WriteFile(reopenPath, exported, 0o600); err != nil {
		t.Fatalf("WriteFile reopen.pcap failed: %v", err)
	}
	reopenBody, _ := json.Marshal(map[string]string{"path": reopenPath})
	rec = doReq(h, http.MethodPost, "/api/open", reopenBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/open failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// 8. Export PCAPNG with markers & notes, re-open from local disk, and verify restoration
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

	ngPath := filepath.Join(tmpDir, "saved-2026.pcapng")
	if err := os.WriteFile(ngPath, exportedNG, 0o600); err != nil {
		t.Fatalf("WriteFile saved-2026.pcapng failed: %v", err)
	}
	ngBody, _ := json.Marshal(map[string]string{"path": ngPath})
	rec = doReq(h, http.MethodPost, "/api/open", ngBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/open pcapng failed: status=%d body=%s", rec.Code, rec.Body.String())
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

	// 9. Export filtered packet list (protocol, marked, anomaly, display filter) to PCAPNG
	//    and verify exported count matches /api/packets query exactly.
	rec = doReq(h, http.MethodGet, "/api/packets?protocol=HTTP", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/packets?protocol=HTTP failed: status=%d", rec.Code)
	}
	var httpQueryRes struct {
		Total   int `json:"total"`
		Matched int `json:"matched"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &httpQueryRes)
	if httpQueryRes.Matched == 0 || httpQueryRes.Matched >= httpQueryRes.Total {
		t.Fatalf("expected strict HTTP subset, got %+v", httpQueryRes)
	}

	rec = doReq(h, http.MethodGet, "/api/export.pcapng?protocol=HTTP&filename=http-only.pcapng", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/export.pcapng?protocol=HTTP failed: status=%d", rec.Code)
	}
	if gotHdr := rec.Header().Get("X-Exported-Packets"); gotHdr != strconv.Itoa(httpQueryRes.Matched) {
		t.Fatalf("expected X-Exported-Packets=%d, got %q", httpQueryRes.Matched, gotHdr)
	}
	httpRd, err := pcapio.NewReader(bytes.NewReader(rec.Body.Bytes()))
	if err != nil {
		t.Fatalf("NewReader on filtered HTTP pcapng failed: %v", err)
	}
	httpExportCount := 0
	for {
		_, err := httpRd.NextPacket()
		if err != nil {
			break
		}
		httpExportCount++
	}
	if httpExportCount != httpQueryRes.Matched {
		t.Fatalf("expected %d exported HTTP packets, got %d", httpQueryRes.Matched, httpExportCount)
	}

	// Verify marked=1 filter export returns only the 2 marked packets
	rec = doReq(h, http.MethodGet, "/api/export.pcapng?marked=1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/export.pcapng?marked=1 failed: status=%d", rec.Code)
	}
	if gotHdr := rec.Header().Get("X-Exported-Packets"); gotHdr != "2" {
		t.Fatalf("expected X-Exported-Packets=2 for marked=1, got %q", gotHdr)
	}

	// Verify anomaly=1 filter export matches /api/packets?anomaly=1
	rec = doReq(h, http.MethodGet, "/api/packets?anomaly=1", nil)
	var anomQueryRes struct {
		Matched int `json:"matched"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &anomQueryRes)
	rec = doReq(h, http.MethodGet, "/api/export.pcapng?anomaly=1", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/export.pcapng?anomaly=1 failed: status=%d", rec.Code)
	}
	if gotHdr := rec.Header().Get("X-Exported-Packets"); gotHdr != strconv.Itoa(anomQueryRes.Matched) {
		t.Fatalf("expected X-Exported-Packets=%d for anomaly=1, got %q", anomQueryRes.Matched, gotHdr)
	}

	// Verify invalid filter expression returns 400 Bad Request
	rec = doReq(h, http.MethodGet, "/api/export.pcapng?filter=ip===", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid export filter, got %d", rec.Code)
	}

	// 10. Save filtered export directly to local disk via POST /api/export/save
	savePath := filepath.Join(tmpDir, "filtered-http.pcapng")
	saveBody, _ := json.Marshal(map[string]any{
		"protocol": "HTTP",
		"format":   "pcapng",
		"path":     savePath,
	})
	rec = doReq(h, http.MethodPost, "/api/export/save", saveBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("POST /api/export/save failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var saveRes struct {
		Supported bool   `json:"supported"`
		Cancelled bool   `json:"cancelled"`
		Path      string `json:"path"`
		Name      string `json:"name"`
		Format    string `json:"format"`
		Packets   int    `json:"packets"`
		Bytes     int64  `json:"bytes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &saveRes); err != nil {
		t.Fatalf("decode save response failed: %v", err)
	}
	if !saveRes.Supported || saveRes.Cancelled || saveRes.Format != "pcapng" || saveRes.Packets != httpQueryRes.Matched || saveRes.Bytes <= 0 {
		t.Fatalf("unexpected save response: %+v", saveRes)
	}
	savedRaw, err := os.ReadFile(savePath)
	if err != nil {
		t.Fatalf("read saved pcapng failed: %v", err)
	}
	savedRd, err := pcapio.NewReader(bytes.NewReader(savedRaw))
	if err != nil {
		t.Fatalf("saved pcapng is invalid: %v", err)
	}
	savedCount := 0
	for {
		if _, err := savedRd.NextPacket(); err != nil {
			break
		}
		savedCount++
	}
	if savedCount != httpQueryRes.Matched {
		t.Fatalf("expected %d packets in saved pcapng, got %d", httpQueryRes.Matched, savedCount)
	}

	// 11. Verify sourcePath tracking on open and in-place Save (overwrite existing file)
	rec = doReq(h, http.MethodGet, "/api/status", nil)
	var stBefore struct {
		SourceName string `json:"sourceName"`
		SourcePath string `json:"sourcePath"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &stBefore)
	if stBefore.SourcePath != ngPath {
		t.Fatalf("expected sourcePath=%q, got %q", ngPath, stBefore.SourcePath)
	}

	// Mark packet 3, then save in-place to ngPath with updateSource=true
	rec = doReq(h, http.MethodPost, "/api/packets/3/mark", []byte(`{"marked":true,"note":"saved in place"}`))
	if rec.Code != http.StatusOK {
		t.Fatalf("mark pkt 3 failed: %d", rec.Code)
	}
	inPlaceBody, _ := json.Marshal(map[string]any{
		"format":       "pcapng",
		"path":         stBefore.SourcePath,
		"updateSource": true,
	})
	rec = doReq(h, http.MethodPost, "/api/export/save", inPlaceBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("in-place save failed: status=%d body=%s", rec.Code, rec.Body.String())
	}

	// Re-open ngPath and verify packet 3 marker was persisted into the original file
	reopenNGBody, _ := json.Marshal(map[string]string{"path": ngPath})
	rec = doReq(h, http.MethodPost, "/api/open", reopenNGBody)
	if rec.Code != http.StatusOK {
		t.Fatalf("re-open ngPath failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	rec = doReq(h, http.MethodGet, "/api/packets/3", nil)
	var pkt3After struct {
		Marked   bool   `json:"marked"`
		MarkNote string `json:"markNote"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &pkt3After)
	if !pkt3After.Marked || pkt3After.MarkNote != "saved in place" {
		t.Fatalf("expected pkt 3 marker persisted after in-place save, got %+v", pkt3After)
	}
}

func TestK8sEndpointsValidation(t *testing.T) {
	st := store.New(1000)
	defer st.Close()
	h := server.New(st, webui.FS()).Handler()

	// GET /api/k8s/contexts should always return HTTP 200 with structured JSON
	rec := doReq(h, http.MethodGet, "/api/k8s/contexts", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/k8s/contexts failed: status=%d body=%s", rec.Code, rec.Body.String())
	}
	var ctxRes struct {
		Available bool `json:"available"`
		Contexts  []any `json:"contexts"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &ctxRes); err != nil {
		t.Fatalf("invalid contexts JSON: %v", err)
	}

	// GET /api/k8s/pods without namespace should return 400
	rec = doReq(h, http.MethodGet, "/api/k8s/pods?context=dummy", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when namespace is missing, got %d", rec.Code)
	}

	// POST /api/capture/start with kind=k8s and missing k8s body should return 400
	rec = doReq(h, http.MethodPost, "/api/capture/start", []byte(`{"kind":"k8s","reset":true}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when k8s options missing, got %d", rec.Code)
	}

	// POST /api/capture/start with kind=k8s and empty pod should return 400
	rec = doReq(h, http.MethodPost, "/api/capture/start", []byte(`{"kind":"k8s","k8s":{"namespace":"default","pod":""}}`))
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 when pod is empty, got %d", rec.Code)
	}
}

func TestIPInfoEndpoint(t *testing.T) {
	st := store.New(1000)
	defer st.Close()
	h := server.New(st, webui.FS()).Handler()

	// Missing ip query parameter -> 400
	rec := doReq(h, http.MethodGet, "/api/ipinfo", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for missing ip, got %d", rec.Code)
	}

	// Invalid IP -> 400
	rec = doReq(h, http.MethodGet, "/api/ipinfo?ip=not-an-ip", nil)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid ip, got %d", rec.Code)
	}

	// Private IP -> 200 immediately with public=false
	rec = doReq(h, http.MethodGet, "/api/ipinfo?ip=10.20.30.40", nil)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for private ip, got %d body=%s", rec.Code, rec.Body.String())
	}
	var res struct {
		IP     string `json:"ip"`
		Public bool   `json:"public"`
		Found  bool   `json:"found"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &res); err != nil {
		t.Fatalf("invalid ipinfo JSON: %v", err)
	}
	if res.IP != "10.20.30.40" || res.Public || res.Found {
		t.Fatalf("unexpected private ipinfo response: %+v", res)
	}
}
