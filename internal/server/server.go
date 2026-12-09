package server

import (
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/premisan/wireremora/internal/capture"
	"github.com/premisan/wireremora/internal/search"
	"github.com/premisan/wireremora/internal/store"
)

// Server exposes the WireRemora HTTP/SSE API and serves the embedded React web UI.
type Server struct {
	store *store.Store
	uiFS  fs.FS
	mux   *http.ServeMux
}

// New constructs a Server bound to the given Store and static UI filesystem.
func New(st *store.Store, uiFS fs.FS) *Server {
	s := &Server{
		store: st,
		uiFS:  uiFS,
		mux:   http.NewServeMux(),
	}
	s.routes()
	return s
}

// Handler returns the root http.Handler with CORS headers for local dev.
func (s *Server) Handler() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Access-Control-Allow-Origin", "*")
		w.Header().Set("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
		w.Header().Set("Access-Control-Allow-Headers", "Content-Type")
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
	s.mux.HandleFunc("POST /api/capture/start", s.handleCaptureStart)
	s.mux.HandleFunc("POST /api/capture/stop", s.handleCaptureStop)
	s.mux.HandleFunc("POST /api/clear", s.handleClear)
	s.mux.HandleFunc("POST /api/upload", s.handleUpload)
	s.mux.HandleFunc("GET /api/export.pcap", s.handleExport)
	s.mux.HandleFunc("GET /api/export.pcapng", s.handleExport)
	s.mux.HandleFunc("GET /api/packets", s.handlePackets)
	s.mux.HandleFunc("GET /api/packets/{id}", s.handlePacketDetail)
	s.mux.HandleFunc("GET /api/packets/{id}/deep", s.handlePacketDeep)
	s.mux.HandleFunc("POST /api/packets/{id}/mark", s.handlePacketMark)
	s.mux.HandleFunc("GET /api/sessions", s.handleSessions)
	s.mux.HandleFunc("GET /api/sessions/{id}", s.handleSessionDetail)
	s.mux.HandleFunc("GET /api/search", s.handleSearch)
	s.mux.HandleFunc("GET /api/analytics", s.handleAnalytics)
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

func (s *Server) handleCaptureStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Interface string `json:"interface"`
		BPF       string `json:"bpf"`
		Reset     bool   `json:"reset"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "invalid request body: "+err.Error())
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

func (s *Server) handleUpload(w http.ResponseWriter, r *http.Request) {
	const maxSize = 256 << 20 // 256 MB
	r.Body = http.MaxBytesReader(w, r.Body, maxSize)

	var reader io.Reader
	fileName := "uploaded.pcap"

	ct := r.Header.Get("Content-Type")
	if strings.HasPrefix(ct, "multipart/form-data") {
		if err := r.ParseMultipartForm(32 << 20); err != nil {
			writeErr(w, http.StatusBadRequest, "parse multipart failed: "+err.Error())
			return
		}
		file, header, err := r.FormFile("file")
		if err != nil {
			writeErr(w, http.StatusBadRequest, "missing form field 'file': "+err.Error())
			return
		}
		defer file.Close()
		reader = file
		if header != nil && header.Filename != "" {
			fileName = header.Filename
		}
	} else {
		if fn := r.URL.Query().Get("name"); fn != "" {
			fileName = fn
		}
		reader = r.Body
	}

	count, err := s.store.LoadPCAPStream(reader, fileName)
	if err != nil {
		writeErr(w, http.StatusBadRequest, "failed to parse pcap/pcapng: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"loaded": count,
		"name":   fileName,
		"status": s.store.Status(),
	})
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	sessionID, _ := strconv.Atoi(q.Get("session"))

	format := strings.ToLower(strings.TrimSpace(q.Get("format")))
	rawName := strings.TrimSpace(q.Get("filename"))
	if format == "" {
		if strings.HasSuffix(r.URL.Path, ".pcapng") || strings.HasSuffix(strings.ToLower(rawName), ".pcapng") {
			format = "pcapng"
		} else {
			format = "pcap"
		}
	}

	data, err := s.store.ExportCapture(q.Get("filter"), sessionID, format)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	filename := sanitizeExportFilename(rawName, format)
	w.Header().Set("Content-Type", "application/vnd.tcpdump.pcap")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, filename))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func sanitizeExportFilename(name, format string) string {
	ext := ".pcap"
	if format == "pcapng" {
		ext = ".pcapng"
	}
	name = strings.TrimSpace(name)
	name = strings.NewReplacer("\"", "", "\r", "", "\n", "", "/", "_", "\\", "_").Replace(name)
	if name == "" {
		return fmt.Sprintf("wireremora-%s%s", time.Now().Format("2006-01-02_15-04-05"), ext)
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
	det := s.store.GetSession(id)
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
