package server

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/url"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/premisan/wiremora/internal/capture"
	"github.com/premisan/wiremora/internal/ipinfo"
	"github.com/premisan/wiremora/internal/k8s"
	"github.com/premisan/wiremora/internal/search"
	"github.com/premisan/wiremora/internal/store"
)

// Server exposes the Wiremora HTTP/SSE API and serves the embedded React web UI.
type Server struct {
	store    *store.Store
	uiFS     fs.FS
	mux      *http.ServeMux
	ipLookup *ipinfo.Lookup
}

// New constructs a Server bound to the given Store and static UI filesystem.
func New(st *store.Store, uiFS fs.FS) *Server {
	s := &Server{
		store:    st,
		uiFS:     uiFS,
		mux:      http.NewServeMux(),
		ipLookup: ipinfo.New(),
	}
	s.routes()
	return s
}

func isLocalOrigin(origin string) bool {
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// Handler returns the root http.Handler with localhost-only CORS protection.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		origin := r.Header.Get("Origin")
		if origin != "" {
			if !isLocalOrigin(origin) {
				writeErr(w, http.StatusForbidden, "cross-origin requests from non-local origins are forbidden")
				return
			}
			w.Header().Set("Access-Control-Allow-Origin", origin)
			w.Header().Set("Vary", "Origin")
		}
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
		w.Header().Set("Access-Control-Expose-Headers", "X-Exported-Packets, Content-Disposition")
		if r.Method == http.MethodOptions {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		s.mux.ServeHTTP(w, r)
	})
}

func (s *Server) routes() {
	s.mux.HandleFunc("GET /api/status", s.handleStatus)
	s.mux.HandleFunc("GET /api/interfaces", s.handleInterfaces)
	s.mux.HandleFunc("GET /api/k8s/contexts", s.handleK8sContexts)
	s.mux.HandleFunc("GET /api/k8s/namespaces", s.handleK8sNamespaces)
	s.mux.HandleFunc("GET /api/k8s/pods", s.handleK8sPods)
	s.mux.HandleFunc("POST /api/capture/start", s.handleCaptureStart)
	s.mux.HandleFunc("POST /api/capture/stop", s.handleCaptureStop)
	s.mux.HandleFunc("POST /api/clear", s.handleClear)
	s.mux.HandleFunc("POST /api/open", s.handleOpenLocalFile)
	s.mux.HandleFunc("POST /api/fs/pick", s.handleFSPick)
	s.mux.HandleFunc("POST /api/export/save", s.handleExportSave)
	s.mux.HandleFunc("GET /api/export.pcap", s.handleExport)
	s.mux.HandleFunc("GET /api/export.pcapng", s.handleExport)
	s.mux.HandleFunc("GET /api/packets", s.handlePackets)
	s.mux.HandleFunc("GET /api/packets/locate", s.handlePacketLocate)
	s.mux.HandleFunc("GET /api/packets/{id}", s.handlePacketDetail)
	s.mux.HandleFunc("GET /api/packets/{id}/deep", s.handlePacketDeep)
	s.mux.HandleFunc("POST /api/packets/{id}/mark", s.handlePacketMark)
	s.mux.HandleFunc("GET /api/sessions", s.handleSessions)
	s.mux.HandleFunc("GET /api/sessions/{id}", s.handleSessionDetail)
	s.mux.HandleFunc("GET /api/search", s.handleSearch)
	s.mux.HandleFunc("GET /api/analytics", s.handleAnalytics)
	s.mux.HandleFunc("GET /api/topology", s.handleTopology)
	s.mux.HandleFunc("GET /api/ipinfo", s.handleIPInfo)
	s.mux.HandleFunc("GET /api/events", s.handleSSE)

	// Embedded SPA handler
	s.mux.HandleFunc("/", s.handleStaticUI)
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Status())
}

func (s *Server) handleInterfaces(w http.ResponseWriter, _ *http.Request) {
	list, err := capture.ListInterfaces()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"interfaces": list})
}

func (s *Server) handleK8sContexts(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, k8s.ListContexts(""))
}

func (s *Server) handleK8sNamespaces(w http.ResponseWriter, r *http.Request) {
	ctxName := strings.TrimSpace(r.URL.Query().Get("context"))
	res := k8s.ListNamespaces(r.Context(), "", ctxName)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleK8sPods(w http.ResponseWriter, r *http.Request) {
	ctxName := strings.TrimSpace(r.URL.Query().Get("context"))
	ns := strings.TrimSpace(r.URL.Query().Get("namespace"))
	if ns == "" {
		writeErr(w, http.StatusBadRequest, "namespace query parameter is required")
		return
	}
	pods, err := k8s.ListPods(r.Context(), "", ctxName, ns)
	if err != nil {
		writeErr(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"context":   ctxName,
		"namespace": ns,
		"pods":      pods,
	})
}

func (s *Server) handleCaptureStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Kind      string              `json:"kind"`
		Interface string              `json:"interface"`
		BPF       string              `json:"bpf"`
		Reset     bool                `json:"reset"`
		K8s       *k8s.CaptureOptions `json:"k8s,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	kind := strings.ToLower(strings.TrimSpace(req.Kind))
	if kind == "k8s" || req.K8s != nil {
		if req.K8s == nil {
			writeErr(w, http.StatusBadRequest, "k8s capture options are required")
			return
		}
		opts := *req.K8s
		if strings.TrimSpace(opts.BPF) == "" {
			opts.BPF = req.BPF
		}
		if err := s.store.StartLiveK8s(opts, req.Reset); err != nil {
			writeErr(w, http.StatusBadRequest, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, s.store.Status())
		return
	}
	if err := s.store.StartLive(req.Interface, req.BPF, req.Reset); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, s.store.Status())
}

func (s *Server) handleCaptureStop(w http.ResponseWriter, _ *http.Request) {
	s.store.StopLive()
	writeJSON(w, http.StatusOK, s.store.Status())
}

func (s *Server) handleClear(w http.ResponseWriter, r *http.Request) {
	keepLive := r.URL.Query().Get("keepLive") == "1" || r.URL.Query().Get("keepLive") == "true"
	if keepLive && s.store.Status().Live.Running {
		s.store.ClearBuffer()
	} else {
		s.store.StopLive()
		s.store.Clear("Empty", "empty")
	}
	writeJSON(w, http.StatusOK, s.store.Status())
}

func (s *Server) handleOpenLocalFile(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Path string `json:"path"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}
	resolved, err := expandLocalPath(req.Path)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	count, err := s.store.LoadPCAPFile(resolved)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "failed to open local pcap/pcapng: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"loaded": count,
		"name":   filepath.Base(resolved),
		"path":   resolved,
		"status": s.store.Status(),
	})
}

func (s *Server) handleFSPick(w http.ResponseWriter, r *http.Request) {
	selected, cancelled, supported, err := pickLocalFileDialog(r.Context())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"path":      selected,
		"cancelled": cancelled,
		"supported": supported,
	})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sessionID, _ := strconv.Atoi(q.Get("session"))
	anomaly := q.Get("anomaly") == "1" || q.Get("anomaly") == "true"
	marked := q.Get("marked") == "1" || q.Get("marked") == "true"

	plan, err := s.store.PrepareExport(store.PacketQuery{
		FilterExpr: q.Get("filter"),
		SessionID:  sessionID,
		Protocol:   q.Get("protocol"),
		Anomaly:    anomaly,
		Marked:     marked,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	rawName := strings.TrimSpace(q.Get("filename"))
	if format == "" {
		if strings.HasSuffix(r.URL.Path, ".pcapng") || strings.HasSuffix(strings.ToLower(rawName), ".pcapng") {
			format = "pcapng"
		} else {
			format = "pcap"
		}
	}

	filename := sanitizeExportFilename(rawName, format)
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.Header().Set("X-Exported-Packets", strconv.Itoa(plan.Count()))
	w.WriteHeader(http.StatusOK)
	_ = s.store.WriteExportPlan(w, plan, format)
}

func (s *Server) handleExportSave(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Filter       string `json:"filter"`
		Session      int    `json:"session"`
		Protocol     string `json:"protocol"`
		Anomaly      bool   `json:"anomaly"`
		Marked       bool   `json:"marked"`
		Format       string `json:"format"`
		Filename     string `json:"filename"`
		Path         string `json:"path"`
		UpdateSource bool   `json:"updateSource"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body: "+err.Error())
		return
	}

	plan, err := s.store.PrepareExport(store.PacketQuery{
		FilterExpr: req.Filter,
		SessionID:  req.Session,
		Protocol:   req.Protocol,
		Anomaly:    req.Anomaly,
		Marked:     req.Marked,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	format := strings.ToLower(strings.TrimSpace(req.Format))
	if format != "pcap" {
		format = "pcapng"
	}
	suggestedName := sanitizeExportFilename(req.Filename, format)

	targetRaw := strings.TrimSpace(req.Path)
	if targetRaw == "" {
		selected, cancelled, supported, pickErr := pickLocalSaveFileDialog(r.Context(), suggestedName)
		if pickErr != nil {
			writeErr(w, http.StatusInternalServerError, pickErr.Error())
			return
		}
		if !supported {
			writeJSON(w, http.StatusOK, map[string]any{"supported": false})
			return
		}
		if cancelled || strings.TrimSpace(selected) == "" {
			writeJSON(w, http.StatusOK, map[string]any{"supported": true, "cancelled": true})
			return
		}
		targetRaw = selected
	}

	resolved, err := expandLocalPath(targetRaw)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	actualFmt := format
	lower := strings.ToLower(resolved)
	if strings.HasSuffix(lower, ".pcap") {
		actualFmt = "pcap"
	} else if strings.HasSuffix(lower, ".pcapng") {
		actualFmt = "pcapng"
	}

	dir := filepath.Dir(resolved)
	tmpFile, err := os.CreateTemp(dir, ".wiremora-export-*.tmp")
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to create output file: "+err.Error())
		return
	}
	tmpPath := tmpFile.Name()
	cleanupTmp := true
	defer func() {
		if cleanupTmp {
			_ = os.Remove(tmpPath)
		}
	}()

	bw := bufio.NewWriterSize(tmpFile, 256*1024)
	if err := s.store.WriteExportPlan(bw, plan, actualFmt); err != nil {
		_ = tmpFile.Close()
		writeErr(w, http.StatusInternalServerError, "failed to write capture file: "+err.Error())
		return
	}
	if err := bw.Flush(); err != nil {
		_ = tmpFile.Close()
		writeErr(w, http.StatusInternalServerError, "failed to flush capture file: "+err.Error())
		return
	}
	info, statErr := tmpFile.Stat()
	if err := tmpFile.Close(); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to close capture file: "+err.Error())
		return
	}
	if err := os.Rename(tmpPath, resolved); err != nil {
		writeErr(w, http.StatusInternalServerError, "failed to save capture file: "+err.Error())
		return
	}
	cleanupTmp = false

	if req.UpdateSource && !s.store.Status().Live.Running {
		s.store.SetSourceFile(resolved)
	}

	var writtenBytes int64
	if statErr == nil {
		writtenBytes = info.Size()
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"supported": true,
		"cancelled": false,
		"path":      resolved,
		"name":      filepath.Base(resolved),
		"format":    actualFmt,
		"packets":   plan.Count(),
		"bytes":     writtenBytes,
		"status":    s.store.Status(),
	})
}

func sanitizeExportFilename(name, format string) string {
	ext := ".pcap"
	if format == "pcapng" {
		ext = ".pcapng"
	}
	name = strings.TrimSpace(name)
	name = strings.NewReplacer("\"", "", "\r", "", "\n", "", "/", "_", "\\", "_").Replace(name)
	if name == "" {
		return fmt.Sprintf("wiremora-%s%s", time.Now().Format("2006-01-02_15-04-05"), ext)
	}
	if !strings.HasSuffix(strings.ToLower(name), ".pcap") && !strings.HasSuffix(strings.ToLower(name), ".pcapng") {
		name += ext
	}
	return name
}

func (s *Server) handlePackets(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sessionID, _ := strconv.Atoi(q.Get("session"))
	offset, _ := strconv.Atoi(q.Get("offset"))
	limit, _ := strconv.Atoi(q.Get("limit"))
	anomaly := q.Get("anomaly") == "1" || q.Get("anomaly") == "true"
	marked := q.Get("marked") == "1" || q.Get("marked") == "true"

	res, err := s.store.QueryPackets(store.PacketQuery{
		FilterExpr: q.Get("filter"),
		SessionID:  sessionID,
		Protocol:   q.Get("protocol"),
		Anomaly:    anomaly,
		Marked:     marked,
		Offset:     offset,
		Limit:      limit,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePacketLocate(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	targetID, err := strconv.Atoi(q.Get("id"))
	if err != nil || targetID < 1 {
		writeErr(w, http.StatusBadRequest, "invalid packet id")
		return
	}
	sessionID, _ := strconv.Atoi(q.Get("session"))
	anomaly := q.Get("anomaly") == "1" || q.Get("anomaly") == "true"
	marked := q.Get("marked") == "1" || q.Get("marked") == "true"

	idx, found, err := s.store.LocatePacket(store.PacketQuery{
		FilterExpr: q.Get("filter"),
		SessionID:  sessionID,
		Protocol:   q.Get("protocol"),
		Anomaly:    anomaly,
		Marked:     marked,
	}, targetID)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"packetId": targetID,
		"index":    idx,
		"found":    found,
	})
}

func (s *Server) handlePacketDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid packet id")
		return
	}
	det := s.store.GetPacket(id)
	if det == nil {
		writeErr(w, http.StatusNotFound, "packet not found")
		return
	}
	writeJSON(w, http.StatusOK, det)
}

func (s *Server) handlePacketDeep(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid packet id")
		return
	}
	layers, err := s.store.DeepDissectPacket(id)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"packetId": id, "layers": layers})
}

func (s *Server) handlePacketMark(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid packet id")
		return
	}
	var req struct {
		Marked *bool   `json:"marked"`
		Note   *string `json:"note"`
	}
	if r.Body != nil {
		_ = json.NewDecoder(r.Body).Decode(&req)
	}
	sum, err := s.store.SetPacketMark(id, req.Marked, req.Note)
	if err != nil {
		writeErr(w, http.StatusNotFound, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"packet": sum,
		"status": s.store.Status(),
	})
}

func (s *Server) handleSessions(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	onlyAnom := q.Get("anomaly") == "1" || q.Get("anomaly") == "true"
	list := s.store.Sessions(q.Get("protocol"), q.Get("state"), onlyAnom)
	writeJSON(w, http.StatusOK, map[string]any{
		"total":    len(list),
		"sessions": list,
	})
}

func (s *Server) handleSessionDetail(w http.ResponseWriter, r *http.Request) {
	id, err := strconv.Atoi(r.PathValue("id"))
	if err != nil {
		writeErr(w, http.StatusBadRequest, "invalid session id")
		return
	}
	q := r.URL.Query()
	evOff, _ := strconv.Atoi(q.Get("eventOffset"))
	evLim, _ := strconv.Atoi(q.Get("eventLimit"))
	chOff, _ := strconv.Atoi(q.Get("chunkOffset"))
	chLim, _ := strconv.Atoi(q.Get("chunkLimit"))
	det := s.store.GetSessionPaged(id, evOff, evLim, chOff, chLim)
	if det == nil {
		writeErr(w, http.StatusNotFound, "session not found")
		return
	}
	writeJSON(w, http.StatusOK, det)
}

func (s *Server) handleSearch(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	pattern := q.Get("q")
	mode := search.Mode(q.Get("mode"))
	caseSens := q.Get("case") == "1" || q.Get("case") == "true"
	scope := q.Get("scope")

	hits, err := s.store.Search(search.Query{
		Pattern:       pattern,
		Mode:          mode,
		CaseSensitive: caseSens,
		Scope:         scope,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"query": pattern,
		"mode":  mode,
		"total": len(hits),
		"hits":  hits,
	})
}

func (s *Server) handleAnalytics(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Analytics())
}

func (s *Server) handleTopology(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	anomaly := q.Get("anomaly") == "1" || q.Get("anomaly") == "true"
	maxNodes, _ := strconv.Atoi(q.Get("maxNodes"))
	data, err := s.store.Topology(store.TopologyQuery{
		FilterExpr: q.Get("filter"),
		Protocol:   q.Get("protocol"),
		Anomaly:    anomaly,
		MaxNodes:   maxNodes,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, data)
}

func (s *Server) handleIPInfo(w http.ResponseWriter, r *http.Request) {
	rawIP := strings.TrimSpace(r.URL.Query().Get("ip"))
	if rawIP == "" {
		writeErr(w, http.StatusBadRequest, "missing ip query parameter")
		return
	}
	info, err := s.ipLookup.Query(r.Context(), rawIP)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleSSE(w http.ResponseWriter, r *http.Request) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeErr(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")

	ch := s.store.Subscribe()
	defer s.store.Unsubscribe(ch)

	// Send initial status immediately
	if data, err := json.Marshal(s.store.Status()); err == nil {
		fmt.Fprintf(w, "event: status\ndata: %s\n\n", data)
		flusher.Flush()
	}

	ctx := r.Context()
	for {
		select {
		case <-ctx.Done():
			return
		case ev, ok := <-ch:
			if !ok {
				return
			}
			data, err := json.Marshal(ev.Payload)
			if err != nil {
				continue
			}
			fmt.Fprintf(w, "event: %s\ndata: %s\n\n", ev.Type, data)
			flusher.Flush()
		}
	}
}

func (s *Server) handleStaticUI(w http.ResponseWriter, r *http.Request) {
	if s.uiFS == nil {
		http.Error(w, "Web UI not bundled. Run `make build`.", http.StatusNotFound)
		return
	}
	cleanPath := strings.TrimPrefix(path.Clean(r.URL.Path), "/")
	if cleanPath == "" || cleanPath == "." {
		cleanPath = "index.html"
	}
	if _, err := fs.Stat(s.uiFS, cleanPath); err != nil {
		// SPA fallback
		cleanPath = "index.html"
	}
	http.ServeFileFS(w, r, s.uiFS, cleanPath)
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}
