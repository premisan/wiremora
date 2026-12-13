package store

import (
	"bytes"
	"io"
	"os"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/premisan/wiremora/internal/pcapio"
	"github.com/premisan/wiremora/internal/search"
)

func TestLargeCaptureDiskBackingAndPaging(t *testing.T) {
	st := New(0)
	defer st.Close()

	base := pcapio.GenerateTestPackets()
	if len(base) == 0 {
		t.Fatal("GenerateTestPackets returned empty slice")
	}

	// Pick an HTTP packet so we can extend its payload past the 256B summary preview cap
	// and verify disk-backed search and lazy full dissection.
	templateHTTP := base[0]
	for _, rp := range base {
		if len(rp.Data) > 100 && bytes.Contains(rp.Data, []byte("HTTP/1.1")) {
			templateHTTP = rp
			break
		}
	}

	const targetCount = 50000
	start := time.Now()
	st.Clear("synthetic-50k.pcapng", "file")
	baseTime := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	for i := 0; i < targetCount; i++ {
		src := base[i%len(base)]
		cp := &pcapio.RawPacket{
			Timestamp:   baseTime.Add(time.Duration(i) * time.Microsecond),
			CaptureLen:  src.CaptureLen,
			OriginalLen: src.OriginalLen,
			LinkType:    src.LinkType,
			Data:        src.Data,
		}
		if i == targetCount-7 {
			extended := make([]byte, len(templateHTTP.Data)+512)
			copy(extended, templateHTTP.Data)
			copy(extended[len(templateHTTP.Data):], bytes.Repeat([]byte("A"), 480))
			copy(extended[len(templateHTTP.Data)+480:], []byte("NEEDLE_TAIL_TOKEN_9999"))
			cp.Data = extended
			cp.CaptureLen = len(extended)
			cp.OriginalLen = len(extended)
			cp.LinkType = templateHTTP.LinkType
		}
		if st.AddRawPacket(cp, false) == nil {
			t.Fatalf("AddRawPacket returned nil at index %d", i)
		}
	}
	elapsed := time.Since(start)

	runtime.GC()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)
	t.Logf("Ingested %d packets in %v (HeapAlloc=%.1f MB)", targetCount, elapsed, float64(ms.HeapAlloc)/(1024*1024))

	status := st.Status()
	if status.PacketCount != targetCount {
		t.Fatalf("expected %d packets, got %d", targetCount, status.PacketCount)
	}
	if status.Truncated {
		t.Fatalf("expected Truncated=false for unlimited store")
	}

	// Verify disk backing file exists and summary packets do not pin raw bytes or full layer trees
	st.mu.RLock()
	backingPath := ""
	if st.backing != nil {
		backingPath = st.backing.path
	}
	sampleSummary := st.packets[targetCount/2]
	st.mu.RUnlock()

	if backingPath == "" {
		t.Fatal("expected disk backing file to be created")
	}
	if _, err := os.Stat(backingPath); err != nil {
		t.Fatalf("backing file missing on disk: %v", err)
	}
	if len(sampleSummary.Raw) != 0 {
		t.Fatalf("summary packet should not retain Raw bytes in RAM, got %d bytes", len(sampleSummary.Raw))
	}
	if len(sampleSummary.Layers) != 0 {
		t.Fatalf("summary packet should not retain full Layers tree in RAM, got %d layers", len(sampleSummary.Layers))
	}

	// 1. High-offset paging fast path
	pageRes, err := st.QueryPackets(PacketQuery{Offset: 49500, Limit: 500})
	if err != nil {
		t.Fatalf("QueryPackets failed: %v", err)
	}
	if pageRes.Matched != targetCount || len(pageRes.Packets) != 500 {
		t.Fatalf("unexpected page result: matched=%d len=%d", pageRes.Matched, len(pageRes.Packets))
	}
	if pageRes.Packets[0].ID != 49501 || pageRes.Packets[499].ID != 50000 {
		t.Fatalf("unexpected page ID bounds: first=%d last=%d", pageRes.Packets[0].ID, pageRes.Packets[499].ID)
	}

	// 2. LocatePacket unfiltered & filtered
	idx, found, err := st.LocatePacket(PacketQuery{}, 49501)
	if err != nil || !found || idx != 49500 {
		t.Fatalf("LocatePacket unfiltered failed: idx=%d found=%v err=%v", idx, found, err)
	}

	// Mark a packet and locate it under marked filter
	if _, err := st.SetPacketMark(49994, boolPtr(true), strPtr("tail-needle")); err != nil {
		t.Fatalf("SetPacketMark failed: %v", err)
	}
	idx, found, err = st.LocatePacket(PacketQuery{Marked: true}, 49994)
	if err != nil || !found || idx != 0 {
		t.Fatalf("LocatePacket marked failed: idx=%d found=%v err=%v", idx, found, err)
	}

	// 3. Lazy full dissection on GetPacket
	det := st.GetPacket(49994)
	if det == nil {
		t.Fatal("GetPacket(49994) returned nil")
	}
	if len(det.Layers) == 0 {
		t.Fatal("GetPacket should return full Layers tree via lazy dissection")
	}
	if len(det.RawBytes) == 0 {
		t.Fatal("GetPacket should return RawBytes from disk backing")
	}
	if !strings.Contains(det.PayloadText, "NEEDLE_TAIL_TOKEN_9999") {
		rawText := make([]byte, len(det.RawBytes))
		for i, b := range det.RawBytes {
			rawText[i] = byte(b)
		}
		if !bytes.Contains(rawText, []byte("NEEDLE_TAIL_TOKEN_9999")) {
			t.Fatalf("expected full packet detail to include tail token from disk backing")
		}
	}

	// 4. Paginated session detail
	sessions := st.Sessions("", "", false)
	if len(sessions) == 0 {
		t.Fatal("expected tracked sessions")
	}
	sdet := st.GetSessionPaged(sessions[0].ID, 0, 25, 0, 10)
	if sdet == nil {
		t.Fatal("GetSessionPaged returned nil")
	}
	if sdet.TotalEvents == 0 || len(sdet.Events) > 25 {
		t.Fatalf("unexpected paged session events: total=%d len=%d", sdet.TotalEvents, len(sdet.Events))
	}
	if len(sdet.Chunks) > 10 {
		t.Fatalf("unexpected paged session chunks: total=%d len=%d", sdet.TotalChunks, len(sdet.Chunks))
	}

	// 5. Disk-backed full search finds the tail token beyond 256B summary preview
	hits, err := st.Search(search.Query{
		Pattern: "NEEDLE_TAIL_TOKEN_9999",
		Mode:    search.ModeText,
		Scope:   "all",
		Limit:   10,
	})
	if err != nil {
		t.Fatalf("Search failed: %v", err)
	}
	if len(hits) != 1 || hits[0].PacketID != 49994 {
		t.Fatalf("expected 1 hit on packet 49994, got %+v", hits)
	}

	// 6. Streaming PCAPNG export (filtered to marked packet) preserves marker & note
	var out bytes.Buffer
	if err := st.WriteExport(&out, "marked", 0, "pcapng"); err != nil {
		t.Fatalf("WriteExport(pcapng) failed: %v", err)
	}
	rd, err := pcapio.NewReader(bytes.NewReader(out.Bytes()))
	if err != nil {
		t.Fatalf("NewReader on exported pcapng failed: %v", err)
	}
	var reloaded []*pcapio.RawPacket
	for {
		rp, err := rd.NextPacket()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatalf("NextPacket on exported pcapng failed: %v", err)
		}
		reloaded = append(reloaded, rp)
	}
	if len(reloaded) != 1 {
		t.Fatalf("expected 1 exported packet, got %d", len(reloaded))
	}
	if !strings.Contains(reloaded[0].Comment, "tail-needle") {
		t.Fatalf("expected exported marker comment preserved, got %q", reloaded[0].Comment)
	}

	// 7. Close() cleans up backing file on disk
	st.Close()
	if _, err := os.Stat(backingPath); !os.IsNotExist(err) {
		t.Fatalf("expected backing file %s to be removed on Close(), stat err=%v", backingPath, err)
	}
}

func TestTopologyAggregationAndFiltering(t *testing.T) {
	st := New(10000)
	defer st.Close()

	st.Clear("sample.pcap", "file")
	for _, rp := range pcapio.GenerateTestPackets() {
		if st.AddRawPacket(rp, false) == nil {
			t.Fatal("AddRawPacket failed")
		}
	}

	topo, err := st.Topology(TopologyQuery{})
	if err != nil {
		t.Fatalf("Topology failed: %v", err)
	}
	if topo.TotalPackets < 30 {
		t.Fatalf("expected >= 30 topology packets, got %d", topo.TotalPackets)
	}
	if len(topo.Nodes) < 6 || len(topo.Edges) < 5 {
		t.Fatalf("expected rich topology graph, got nodes=%d edges=%d", len(topo.Nodes), len(topo.Edges))
	}

	// Verify DNS / TLS / HTTP hostname enrichment and role detection
	nodesByIP := make(map[string]TopologyNode, len(topo.Nodes))
	for _, n := range topo.Nodes {
		nodesByIP[n.IP] = n
	}
	apiNode, ok := nodesByIP["203.0.113.10"]
	if !ok {
		t.Fatalf("expected api server node 203.0.113.10 in topology")
	}
	hasAPIDomain := false
	for _, h := range apiNode.Hostnames {
		if h == "api.example.test" {
			hasAPIDomain = true
			break
		}
	}
	if !hasAPIDomain {
		t.Fatalf("expected hostname api.example.test resolved for 203.0.113.10, got %v", apiNode.Hostnames)
	}

	dnsNode, ok := nodesByIP["198.51.100.53"]
	if !ok || dnsNode.Role != "dns" {
		t.Fatalf("expected 198.51.100.53 to be detected as dns role, got %+v", dnsNode)
	}

	// Verify protocol filter & HTTP display filter presets
	httpTopo, err := st.Topology(TopologyQuery{Protocol: "HTTP"})
	if err != nil {
		t.Fatalf("Topology HTTP filter failed: %v", err)
	}
	if len(httpTopo.Edges) == 0 || len(httpTopo.Nodes) >= len(topo.Nodes) {
		t.Fatalf("expected filtered HTTP subset, got nodes=%d edges=%d", len(httpTopo.Nodes), len(httpTopo.Edges))
	}

	httpExprTopo, err := st.Topology(TopologyQuery{FilterExpr: "http"})
	if err != nil {
		t.Fatalf("Topology FilterExpr=http failed: %v", err)
	}
	if len(httpExprTopo.Edges) == 0 || len(httpExprTopo.Nodes) != len(httpTopo.Nodes) {
		t.Fatalf("expected FilterExpr=http to match HTTP protocol nodes (%d vs %d)", len(httpExprTopo.Nodes), len(httpTopo.Nodes))
	}

	httpErrTopo, err := st.Topology(TopologyQuery{FilterExpr: "http && http.status >= 400"})
	if err != nil {
		t.Fatalf("Topology HTTP error preset failed: %v", err)
	}
	if len(httpErrTopo.Edges) == 0 {
		t.Fatalf("expected HTTP 4xx/5xx error edges in sample capture")
	}

	// Verify anomaly-only filter
	anomTopo, err := st.Topology(TopologyQuery{Anomaly: true})
	if err != nil {
		t.Fatalf("Topology anomaly filter failed: %v", err)
	}
	if len(anomTopo.Edges) == 0 {
		t.Fatalf("expected anomalous edges in sample capture")
	}
	for _, e := range anomTopo.Edges {
		if e.AnomalyCount == 0 {
			t.Fatalf("expected every edge in anomaly-only topology to have anomalies, got %+v", e)
		}
	}

	// Verify maxNodes truncation
	capped, err := st.Topology(TopologyQuery{MaxNodes: 3})
	if err != nil {
		t.Fatalf("Topology maxNodes failed: %v", err)
	}
	if !capped.Truncated || len(capped.Nodes) != 3 || capped.TotalNodes != len(topo.Nodes) {
		t.Fatalf("expected truncated=true with 3/%d nodes, got truncated=%v len=%d total=%d",
			len(topo.Nodes), capped.Truncated, len(capped.Nodes), capped.TotalNodes)
	}
}

func boolPtr(b bool) *bool    { return &b }
func strPtr(s string) *string { return &s }
