package store

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/premisan/wiremora/internal/capture"
	"github.com/premisan/wiremora/internal/dissect"
	"github.com/premisan/wiremora/internal/filter"
	"github.com/premisan/wiremora/internal/k8s"
	"github.com/premisan/wiremora/internal/pcapio"
	"github.com/premisan/wiremora/internal/search"
	"github.com/premisan/wiremora/internal/session"
)

// EventType identifies live SSE notifications sent to browser clients.
type EventType string

const (
	EventPackets EventType = "packets"
	EventReset   EventType = "reset"
	EventStatus  EventType = "status"
)

// Event is pushed over SSE to connected web clients.
type Event struct {
	Type    EventType `json:"type"`
	Payload any       `json:"payload"`
}

// Analytics aggregates traffic stats for the real-time dashboard.
type Analytics struct {
	TotalPackets  int              `json:"totalPackets"`
	TotalBytes    int64            `json:"totalBytes"`
	TotalSessions int              `json:"totalSessions"`
	DurationSec   float64          `json:"durationSec"`
	Protocols     []KVCount        `json:"protocols"`
	SessionStates []KVCount        `json:"sessionStates"`
	Anomalies     []KVCount        `json:"anomalies"`
	TopTalkers    []TalkerStat     `json:"topTalkers"`
	Timeline      []TimelineBucket `json:"timeline"`
}

// KVCount is a labeled count pair for charts.
type KVCount struct {
	Name  string `json:"name"`
	Count int    `json:"count"`
	Bytes int64  `json:"bytes,omitempty"`
}

// TalkerStat summarizes bytes and packets per IP endpoint.
type TalkerStat struct {
	IP      string `json:"ip"`
	Packets int    `json:"packets"`
	Bytes   int64  `json:"bytes"`
}

// TimelineBucket aggregates packets & bytes into a time slice for the I/O chart.
type TimelineBucket struct {
	RelSec    float64 `json:"relSec"`
	EndRelSec float64 `json:"endRelSec"`
	Timestamp string  `json:"timestamp,omitempty"`
	Packets   int     `json:"packets"`
	Bytes     int64   `json:"bytes"`
	Anomalies int     `json:"anomalies"`
}

// Store holds compact packet indices, disk-backed raw wire bytes, tracked sessions,
// live capture state, and SSE subscribers.
type Store struct {
	mu          sync.RWMutex
	packets     []*dissect.Packet
	backing     *rawBacking
	tracker     *session.Tracker
	sourceName  string
	sourceKind  string // "empty", "file", "live", "stdin"
	sourcePath  string
	linkType    uint32
	totalBytes  int64
	maxPackets  int // <= 0 means unlimited
	truncated   bool
	live        *capture.LiveSession
	tshark      capture.TSharkStatus
	subs        map[chan Event]struct{}
	batchMu     sync.Mutex
	pendingPkts []dissect.PacketSummary
	stopFlush   chan struct{}
}

// New creates a new thread-safe packet Store. maxPackets <= 0 means unlimited.
func New(maxPackets int) *Store {
	s := &Store{
		backing:    newRawBacking(),
		tracker:    session.NewTracker(),
		sourceName: "Empty",
		sourceKind: "empty",
		linkType:   pcapio.LinkTypeEthernet,
		maxPackets: maxPackets,
		live:       capture.NewLiveSession(),
		tshark:     capture.DetectTShark(),
		subs:       make(map[chan Event]struct{}),
		stopFlush:  make(chan struct{}),
	}
	go s.flushLoop()
	return s
}

// Close stops background tasks and deletes the temporary raw backing file.
func (s *Store) Close() {
	s.live.Stop()
	select {
	case <-s.stopFlush:
	default:
		close(s.stopFlush)
	}
	s.backing.Close()
}

func (s *Store) flushLoop() {
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()
	for {
		select {
		case <-s.stopFlush:
			return
		case <-ticker.C:
			s.batchMu.Lock()
			if len(s.pendingPkts) == 0 {
				s.batchMu.Unlock()
				continue
			}
			batch := s.pendingPkts
			s.pendingPkts = nil
			s.batchMu.Unlock()
			s.broadcast(Event{Type: EventPackets, Payload: batch})
		}
	}
}

// Subscribe registers a client channel for SSE events.
func (s *Store) Subscribe() chan Event {
	ch := make(chan Event, 64)
	s.mu.Lock()
	s.subs[ch] = struct{}{}
	s.mu.Unlock()
	return ch
}

// Unsubscribe removes a client channel.
func (s *Store) Unsubscribe(ch chan Event) {
	s.mu.Lock()
	delete(s.subs, ch)
	s.mu.Unlock()
	close(ch)
}

func (s *Store) broadcast(ev Event) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for ch := range s.subs {
		select {
		case ch <- ev:
		default:
		}
	}
}

// StatusSnapshot reports current capture & engine metadata.
type StatusSnapshot struct {
	SourceName   string               `json:"sourceName"`
	SourceKind   string               `json:"sourceKind"`
	SourcePath   string               `json:"sourcePath,omitempty"`
	PacketCount  int                  `json:"packetCount"`
	SessionCount int                  `json:"sessionCount"`
	MarkedCount  int                  `json:"markedCount"`
	MarkedIDs    []int                `json:"markedIds,omitempty"`
	TotalBytes   int64                `json:"totalBytes"`
	MaxPackets   int                  `json:"maxPackets"`
	Truncated    bool                 `json:"truncated,omitempty"`
	Live         capture.Status       `json:"live"`
	TShark       capture.TSharkStatus `json:"tshark"`
}

func (s *Store) Status() StatusSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var markedIDs []int
	for _, p := range s.packets {
		if p.Marked {
			markedIDs = append(markedIDs, p.ID)
		}
	}
	return StatusSnapshot{
		SourceName:   s.sourceName,
		SourceKind:   s.sourceKind,
		SourcePath:   s.sourcePath,
		PacketCount:  len(s.packets),
		SessionCount: len(s.tracker.Sessions()),
		MarkedCount:  len(markedIDs),
		MarkedIDs:    markedIDs,
		TotalBytes:   s.totalBytes,
		MaxPackets:   s.maxPackets,
		Truncated:    s.truncated,
		Live:         s.live.Status(),
		TShark:       s.tshark,
	}
}

// Clear resets the store, deletes the backing spill file, and notifies subscribers.
func (s *Store) Clear(sourceName, sourceKind string) {
	if sourceKind == "" {
		sourceKind = "empty"
	}
	s.mu.Lock()
	s.packets = nil
	s.backing.Reset()
	s.tracker.Reset()
	s.totalBytes = 0
	s.truncated = false
	s.sourceName = sourceName
	s.sourceKind = sourceKind
	s.sourcePath = ""
	s.mu.Unlock()

	s.batchMu.Lock()
	s.pendingPkts = nil
	s.batchMu.Unlock()

	s.broadcast(Event{Type: EventReset, Payload: map[string]any{"sourceName": sourceName, "sourceKind": sourceKind}})
	s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
}

// ClearBuffer empties accumulated packets and sessions while preserving the active capture source.
func (s *Store) ClearBuffer() {
	s.mu.Lock()
	s.packets = nil
	s.backing.Reset()
	s.tracker.Reset()
	s.totalBytes = 0
	s.truncated = false
	name := s.sourceName
	kind := s.sourceKind
	s.mu.Unlock()

	s.batchMu.Lock()
	s.pendingPkts = nil
	s.batchMu.Unlock()

	s.broadcast(Event{Type: EventReset, Payload: map[string]any{"sourceName": name, "sourceKind": kind}})
	s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
}

// AddRawPacket spills wire bytes to disk backing, runs fast summary dissection, and tracks session state.
func (s *Store) AddRawPacket(raw *pcapio.RawPacket, streamNotify bool) *dissect.Packet {
	s.mu.Lock()
	if s.maxPackets > 0 && len(s.packets) >= s.maxPackets {
		s.truncated = true
		s.mu.Unlock()
		return nil
	}
	if err := s.backing.Append(raw); err != nil {
		s.mu.Unlock()
		return nil
	}
	id := len(s.packets) + 1
	pkt := dissect.DissectSummary(id, raw)
	applyRawCommentToPacket(pkt, raw.Comment)
	s.tracker.Track(pkt)
	s.packets = append(s.packets, pkt)
	s.totalBytes += int64(raw.OriginalLen)
	if id == 1 {
		s.linkType = raw.LinkType
	}
	var summary dissect.PacketSummary
	if streamNotify {
		summary = pkt.Summary()
	}
	s.mu.Unlock()

	if streamNotify {
		s.batchMu.Lock()
		s.pendingPkts = append(s.pendingPkts, summary)
		s.batchMu.Unlock()
	}
	return pkt
}

// LoadPCAPFile opens a local PCAP/PCAPNG file directly from disk using a 256KB read buffer.
func (s *Store) LoadPCAPFile(filePath string) (int, error) {
	absPath, absErr := filepath.Abs(filePath)
	if absErr != nil {
		absPath = filePath
	}
	f, err := os.Open(absPath)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return 0, err
	}
	if info.IsDir() {
		return 0, fmt.Errorf("%s is a directory", absPath)
	}
	br := bufio.NewReaderSize(f, 256*1024)
	count, err := s.LoadPCAPStream(br, filepath.Base(absPath))
	if err != nil {
		return count, err
	}
	s.SetSourceFile(absPath)
	return count, nil
}

// SetSourceFile associates the store with a local capture file path (for in-place Save).
func (s *Store) SetSourceFile(filePath string) {
	absPath, err := filepath.Abs(filePath)
	if err != nil {
		absPath = filePath
	}
	s.mu.Lock()
	s.sourcePath = absPath
	s.sourceName = filepath.Base(absPath)
	s.sourceKind = "file"
	s.mu.Unlock()
	s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
}

// LoadPCAPStream streams packets from a PCAP/PCAPNG io.Reader into disk-backed storage.
func (s *Store) LoadPCAPStream(r io.Reader, name string) (int, error) {
	s.live.Stop()
	reader, err := pcapio.NewReader(r)
	if err != nil {
		return 0, err
	}

	s.Clear(name, "file")
	count := 0
	for {
		raw, err := reader.NextPacket()
		if err == io.EOF {
			break
		}
		if err != nil {
			return count, err
		}
		if s.AddRawPacket(raw, false) == nil {
			break
		}
		count++
	}
	s.broadcast(Event{Type: EventReset, Payload: map[string]any{"sourceName": name, "sourceKind": "file", "count": count}})
	s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
	return count, nil
}

// StartLive begins capturing packets from a network interface.
func (s *Store) StartLive(iface, bpf string, reset bool) error {
	if reset {
		s.Clear("Live: "+iface, "live")
	} else {
		s.mu.Lock()
		s.sourceName = "Live: " + iface
		s.sourceKind = "live"
		s.sourcePath = ""
		s.mu.Unlock()
	}
	err := s.live.Start(iface, bpf,
		func(raw *pcapio.RawPacket) {
			s.AddRawPacket(raw, true)
		},
		func(_ error) {
			s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
		},
	)
	if err != nil {
		return err
	}
	s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
	return nil
}

// StartLiveK8s begins streaming live packets from a Kubernetes pod via an ephemeral debug container.
func (s *Store) StartLiveK8s(opts k8s.CaptureOptions, reset bool) error {
	norm, err := opts.Normalized()
	if err != nil {
		return err
	}
	if cur := s.live.Status(); cur.Running {
		return fmt.Errorf("live capture already running on %s", cur.Interface)
	}
	cc, err := k8s.NewClientContext(norm.Kubeconfig, norm.Context, norm.Namespace)
	if err != nil {
		return err
	}

	sourceName := fmt.Sprintf("K8s: %s/%s", cc.Namespace, norm.Pod)
	if norm.Container != "" {
		sourceName = fmt.Sprintf("K8s: %s/%s (%s)", cc.Namespace, norm.Pod, norm.Container)
	}

	if reset {
		s.Clear(sourceName, "k8s")
	} else {
		s.mu.Lock()
		s.sourceName = sourceName
		s.sourceKind = "k8s"
		s.sourcePath = ""
		s.mu.Unlock()
	}

	err = s.live.StartK8s(
		cc,
		norm,
		func(raw *pcapio.RawPacket) {
			s.AddRawPacket(raw, true)
		},
		func() {
			s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
		},
		func(_ error) {
			s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
		},
	)
	if err != nil {
		return err
	}
	s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
	return nil
}

// StopLive halts any running live capture.
func (s *Store) StopLive() {
	s.live.Stop()
	s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
}

// PacketQuery defines filtering and pagination for packet listing.
type PacketQuery struct {
	FilterExpr string
	SessionID  int
	Protocol   string
	Anomaly    bool
	Marked     bool
	Offset     int
	Limit      int
}

type PacketQueryResult struct {
	Total   int                     `json:"total"`
	Matched int                     `json:"matched"`
	Offset  int                     `json:"offset"`
	Packets []dissect.PacketSummary `json:"packets"`
}

func (s *Store) matchPacketQuery(p *dissect.Packet, q PacketQuery, expr *filter.Expr) bool {
	if q.SessionID > 0 && p.SessionID != q.SessionID {
		return false
	}
	if q.Protocol != "" && !strings.EqualFold(p.Protocol, q.Protocol) && !strings.EqualFold(p.Transport, q.Protocol) {
		return false
	}
	if q.Anomaly && len(p.Anomalies) == 0 {
		return false
	}
	if q.Marked && !p.Marked {
		return false
	}
	var ctx filter.Context
	if sess := s.tracker.GetSessionByID(p.SessionID); sess != nil {
		ctx.SessionState = sess.State
		ctx.SessionHost = sess.HostName
	}
	pid := p.ID
	ctx.ReadRaw = func() []byte {
		return s.backing.ReadBytes(pid)
	}
	return expr.Match(p, ctx)
}

func (s *Store) QueryPackets(q PacketQuery) (*PacketQueryResult, error) {
	expr, err := filter.Compile(q.FilterExpr)
	if err != nil {
		return nil, err
	}
	if q.Limit <= 0 {
		q.Limit = 500
	}
	if q.Limit > 5000 {
		q.Limit = 5000
	}
	if q.Offset < 0 {
		q.Offset = 0
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	total := len(s.packets)
	// Fast O(1) slice when no filter is active!
	if q.FilterExpr == "" && q.SessionID <= 0 && q.Protocol == "" && !q.Anomaly && !q.Marked {
		end := min(total, q.Offset+q.Limit)
		out := make([]dissect.PacketSummary, 0, max(0, end-q.Offset))
		for i := q.Offset; i < end; i++ {
			out = append(out, s.packets[i].Summary())
		}
		return &PacketQueryResult{
			Total:   total,
			Matched: total,
			Offset:  q.Offset,
			Packets: out,
		}, nil
	}

	matched := 0
	out := make([]dissect.PacketSummary, 0, min(q.Limit, total))
	for _, p := range s.packets {
		if !s.matchPacketQuery(p, q, expr) {
			continue
		}
		if matched >= q.Offset && len(out) < q.Limit {
			out = append(out, p.Summary())
		}
		matched++
	}

	return &PacketQueryResult{
		Total:   total,
		Matched: matched,
		Offset:  q.Offset,
		Packets: out,
	}, nil
}

// LocatePacket returns the 0-based row index of targetID within the given filtered PacketQuery.
func (s *Store) LocatePacket(q PacketQuery, targetID int) (int, bool, error) {
	expr, err := filter.Compile(q.FilterExpr)
	if err != nil {
		return -1, false, err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()

	if targetID < 1 || targetID > len(s.packets) {
		return -1, false, nil
	}
	// Fast O(1) when unfiltered
	if q.FilterExpr == "" && q.SessionID <= 0 && q.Protocol == "" && !q.Anomaly && !q.Marked {
		return targetID - 1, true, nil
	}

	idx := 0
	for _, p := range s.packets {
		if !s.matchPacketQuery(p, q, expr) {
			continue
		}
		if p.ID == targetID {
			return idx, true, nil
		}
		idx++
	}
	return -1, false, nil
}

// PacketDetail extends dissect.Packet with raw bytes and session context for the UI inspector.
type PacketDetail struct {
	*dissect.Packet
	RawBytes       []int  `json:"rawBytes"`
	SessionState   string `json:"sessionState,omitempty"`
	SessionHost    string `json:"sessionHost,omitempty"`
	SessionPackets int    `json:"sessionPackets,omitempty"`
	NextInSession  int    `json:"nextInSession,omitempty"`
	PrevInSession  int    `json:"prevInSession,omitempty"`
}

// GetPacket lazily reads raw wire bytes from disk backing and runs full dissection for 1 packet.
func (s *Store) GetPacket(id int) *PacketDetail {
	s.mu.RLock()
	if id < 1 || id > len(s.packets) {
		s.mu.RUnlock()
		return nil
	}
	indexed := s.packets[id-1]
	raw := s.backing.ReadRaw(id)
	var sessState, sessHost string
	var sessPkts, prevInSess, nextInSess int
	if sess := s.tracker.GetSessionByID(indexed.SessionID); sess != nil {
		sessState = sess.State
		sessHost = sess.HostName
		sessPkts = sess.PacketCount
		// Binary search PacketIDs (strictly increasing!) for O(log N) prev/next lookup
		pos := sort.SearchInts(sess.PacketIDs, indexed.ID)
		if pos < len(sess.PacketIDs) && sess.PacketIDs[pos] == indexed.ID {
			if pos > 0 {
				prevInSess = sess.PacketIDs[pos-1]
			}
			if pos+1 < len(sess.PacketIDs) {
				nextInSess = sess.PacketIDs[pos+1]
			}
		}
	}
	// Copy tracked metadata under RLock
	relTimeSec := indexed.RelTimeSec
	deltaMs := indexed.DeltaMs
	sessionID := indexed.SessionID
	sessionColor := indexed.SessionColor
	direction := indexed.Direction
	sessionPhase := indexed.SessionPhase
	relatedPacket := indexed.RelatedPacket
	relationType := indexed.RelationType
	marked := indexed.Marked
	markNote := indexed.MarkNote
	anomalies := append([]string(nil), indexed.Anomalies...)
	var tcpRelSeq, tcpRelAck uint32
	var tcpIsRetrans bool
	if indexed.TCP != nil {
		tcpRelSeq = indexed.TCP.RelSeq
		tcpRelAck = indexed.TCP.RelAck
		tcpIsRetrans = indexed.TCP.IsRetrans
	}
	s.mu.RUnlock()

	var full *dissect.Packet
	var rawBytes []byte
	if raw != nil {
		full = dissect.Dissect(id, raw)
		rawBytes = raw.Data
	} else {
		cp := *indexed
		full = &cp
	}

	// Overlay tracked session/marker/relation state onto the freshly dissected full packet
	full.RelTimeSec = relTimeSec
	full.DeltaMs = deltaMs
	full.SessionID = sessionID
	full.SessionColor = sessionColor
	full.Direction = direction
	full.SessionPhase = sessionPhase
	full.RelatedPacket = relatedPacket
	full.RelationType = relationType
	full.Marked = marked
	full.MarkNote = markNote
	if len(anomalies) > 0 {
		full.Anomalies = anomalies
	}
	if full.TCP != nil {
		full.TCP.RelSeq = tcpRelSeq
		full.TCP.RelAck = tcpRelAck
		full.TCP.IsRetrans = tcpIsRetrans
		if tcpIsRetrans && !strings.HasPrefix(full.Info, "[TCP Retransmission]") {
			full.Info = "[TCP Retransmission] " + full.Info
		}
	}

	rawInts := make([]int, len(rawBytes))
	for i, b := range rawBytes {
		rawInts[i] = int(b)
	}

	return &PacketDetail{
		Packet:         full,
		RawBytes:       rawInts,
		SessionState:   sessState,
		SessionHost:    sessHost,
		SessionPackets: sessPkts,
		PrevInSession:  prevInSess,
		NextInSession:  nextInSess,
	}
}

// DeepDissectPacket invokes tshark on the requested packet ID.
func (s *Store) DeepDissectPacket(id int) ([]dissect.Layer, error) {
	s.mu.RLock()
	if id < 1 || id > len(s.packets) {
		s.mu.RUnlock()
		return nil, fmt.Errorf("packet %d not found", id)
	}
	raw := s.backing.ReadRaw(id)
	s.mu.RUnlock()
	if raw == nil {
		return nil, fmt.Errorf("raw data for packet %d unavailable", id)
	}
	return capture.DeepDissectPacket(raw)
}

// Sessions returns tracked sessions, optionally filtered.
func (s *Store) Sessions(protocol, state string, onlyAnomaly bool) []*session.Session {
	s.mu.RLock()
	defer s.mu.RUnlock()
	all := s.tracker.Sessions()
	var out []*session.Session
	for _, sess := range all {
		if protocol != "" && !strings.EqualFold(sess.Protocol, protocol) && !strings.EqualFold(sess.Transport, protocol) {
			continue
		}
		if state != "" && !strings.EqualFold(sess.State, state) {
			continue
		}
		if onlyAnomaly && sess.AnomalyCount == 0 {
			continue
		}
		out = append(out, sess)
	}
	return out
}

// SetPacketMark sets or toggles a bookmark/marker and optional note on a packet.
func (s *Store) SetPacketMark(id int, marked *bool, note *string) (*dissect.PacketSummary, error) {
	s.mu.Lock()
	if id < 1 || id > len(s.packets) {
		s.mu.Unlock()
		return nil, fmt.Errorf("packet %d not found", id)
	}
	p := s.packets[id-1]
	if marked != nil {
		p.Marked = *marked
	} else {
		p.Marked = !p.Marked
	}
	if !p.Marked {
		p.MarkNote = ""
	} else if note != nil {
		p.MarkNote = strings.TrimSpace(*note)
	}
	sum := p.Summary()
	s.mu.Unlock()

	s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
	return &sum, nil
}

// GetSession returns lazily built, paginated timeline events and Follow-Stream chunks for a session ID.
func (s *Store) GetSession(id int) *session.SessionDetail {
	return s.GetSessionPaged(id, 0, 500, 0, 200)
}

// GetSessionPaged returns a slice of events and Follow-Stream chunks for large sessions.
func (s *Store) GetSessionPaged(id, eventOffset, eventLimit, chunkOffset, chunkLimit int) *session.SessionDetail {
	s.mu.RLock()
	defer s.mu.RUnlock()
	sess := s.tracker.GetSessionByID(id)
	if sess == nil {
		return nil
	}
	return session.BuildDetail(sess, s.packets, s.backing.ReadBytes, eventOffset, eventLimit, chunkOffset, chunkLimit)
}

// Search executes a payload/message search across stored packets using lazy disk reads.
func (s *Store) Search(q search.Query) ([]search.Hit, error) {
	s.mu.RLock()
	pkts := make([]*dissect.Packet, len(s.packets))
	copy(pkts, s.packets)
	s.mu.RUnlock()

	q.ReadRaw = s.backing.ReadBytes
	return search.Execute(pkts, q)
}

const markCommentPrefix = "[wiremora:mark]"

func applyRawCommentToPacket(pkt *dissect.Packet, comment string) {
	c := strings.TrimSpace(comment)
	if c == "" {
		return
	}
	pkt.Marked = true
	if strings.HasPrefix(c, markCommentPrefix) {
		pkt.MarkNote = strings.TrimSpace(strings.TrimPrefix(c, markCommentPrefix))
	} else {
		pkt.MarkNote = c
	}
}

func encodePacketComment(p *dissect.Packet) string {
	if !p.Marked {
		return ""
	}
	if p.MarkNote != "" {
		return markCommentPrefix + " " + p.MarkNote
	}
	return markCommentPrefix
}

type exportItem struct {
	id      int
	comment string
}

// ExportPlan holds a snapshot of matched packet IDs and comments ready to stream to disk/HTTP.
type ExportPlan struct {
	linkType uint32
	items    []exportItem
}

// Count returns the number of packets that will be written by this export plan.
func (ep *ExportPlan) Count() int {
	if ep == nil {
		return 0
	}
	return len(ep.items)
}

// PrepareExport compiles the PacketQuery filter and snapshots matching packet IDs using the
// exact same matching logic as QueryPackets (display filter, session, protocol, anomaly, marked).
func (s *Store) PrepareExport(q PacketQuery) (*ExportPlan, error) {
	expr, err := filter.Compile(q.FilterExpr)
	if err != nil {
		return nil, err
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	plan := &ExportPlan{
		linkType: s.linkType,
	}
	for _, p := range s.packets {
		if !s.matchPacketQuery(p, q, expr) {
			continue
		}
		plan.items = append(plan.items, exportItem{id: p.ID, comment: encodePacketComment(p)})
	}
	return plan, nil
}

// WriteExportPlan streams packets selected by plan directly into w in PCAPNG or classic PCAP format.
func (s *Store) WriteExportPlan(w io.Writer, plan *ExportPlan, format string) error {
	if plan == nil {
		plan = &ExportPlan{linkType: pcapio.LinkTypeEthernet}
	}
	if strings.EqualFold(format, "pcap") {
		return pcapio.WritePCAPStream(w, plan.linkType, len(plan.items), func(idx int) *pcapio.RawPacket {
			return s.backing.ReadRaw(plan.items[idx].id)
		})
	}
	return pcapio.WritePCAPNGStream(w, plan.linkType, len(plan.items), func(idx int) *pcapio.RawPacket {
		raw := s.backing.ReadRaw(plan.items[idx].id)
		if raw != nil {
			raw.Comment = plan.items[idx].comment
		}
		return raw
	})
}

// WriteExportQuery streams packets matching the full PacketQuery directly into w in PCAPNG or classic PCAP format.
func (s *Store) WriteExportQuery(w io.Writer, q PacketQuery, format string) error {
	plan, err := s.PrepareExport(q)
	if err != nil {
		return err
	}
	return s.WriteExportPlan(w, plan, format)
}

// WriteExport streams matching packets directly into w in PCAPNG or classic PCAP format without buffering the full file in RAM.
func (s *Store) WriteExport(w io.Writer, filterExpr string, sessionID int, format string) error {
	return s.WriteExportQuery(w, PacketQuery{
		FilterExpr: filterExpr,
		SessionID:  sessionID,
	}, format)
}

// ExportCapture serializes matching packets into an in-memory byte slice (for small exports/tests).
func (s *Store) ExportCapture(filterExpr string, sessionID int, format string) ([]byte, error) {
	var buf bytes.Buffer
	if err := s.WriteExport(&buf, filterExpr, sessionID, format); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// ExportPCAP serializes matching packets into classic PCAP bytes.
func (s *Store) ExportPCAP(filterExpr string, sessionID int) ([]byte, error) {
	return s.ExportCapture(filterExpr, sessionID, "pcap")
}

// Analytics computes traffic distribution, top talkers, anomaly counts, and time-series I/O buckets.
func (s *Store) Analytics() Analytics {
	s.mu.RLock()
	defer s.mu.RUnlock()

	protoMap := make(map[string]*KVCount)
	stateMap := make(map[string]int)
	anomMap := make(map[string]int)
	talkerMap := make(map[string]*TalkerStat)

	var durSec float64
	if len(s.packets) > 1 {
		durSec = s.packets[len(s.packets)-1].RelTimeSec
	}

	const numBuckets = 30
	bucketWidth := durSec / float64(numBuckets)
	if bucketWidth <= 0 {
		bucketWidth = 1.0
	}
	buckets := make([]TimelineBucket, numBuckets)
	var baseTS time.Time
	if len(s.packets) > 0 {
		baseTS = s.packets[0].Timestamp
	}
	for i := range buckets {
		startSec := float64(i) * bucketWidth
		endSec := float64(i+1) * bucketWidth
		if i == numBuckets-1 && durSec > startSec {
			endSec = durSec
		}
		buckets[i].RelSec = startSec
		buckets[i].EndRelSec = endSec
		if !baseTS.IsZero() {
			buckets[i].Timestamp = baseTS.Add(time.Duration(startSec * float64(time.Second))).Format(time.RFC3339Nano)
		}
	}

	for _, p := range s.packets {
		pc, ok := protoMap[p.Protocol]
		if !ok {
			pc = &KVCount{Name: p.Protocol}
			protoMap[p.Protocol] = pc
		}
		pc.Count++
		pc.Bytes += int64(p.OriginalLen)

		for _, a := range p.Anomalies {
			anomMap[a]++
		}

		for _, ip := range []string{p.SrcIP, p.DstIP} {
			if ip == "" {
				continue
			}
			tk, ok := talkerMap[ip]
			if !ok {
				tk = &TalkerStat{IP: ip}
				talkerMap[ip] = tk
			}
			tk.Packets++
			tk.Bytes += int64(p.OriginalLen)
		}

		idx := int(p.RelTimeSec / bucketWidth)
		if idx < 0 {
			idx = 0
		}
		if idx >= numBuckets {
			idx = numBuckets - 1
		}
		buckets[idx].Packets++
		buckets[idx].Bytes += int64(p.OriginalLen)
		if len(p.Anomalies) > 0 {
			buckets[idx].Anomalies++
		}
	}

	sessions := s.tracker.Sessions()
	for _, sess := range sessions {
		stateMap[sess.State]++
	}

	var protos []KVCount
	for _, v := range protoMap {
		protos = append(protos, *v)
	}
	sort.Slice(protos, func(i, j int) bool { return protos[i].Count > protos[j].Count })

	var states []KVCount
	for k, v := range stateMap {
		states = append(states, KVCount{Name: k, Count: v})
	}
	sort.Slice(states, func(i, j int) bool { return states[i].Count > states[j].Count })

	var anoms []KVCount
	for k, v := range anomMap {
		anoms = append(anoms, KVCount{Name: k, Count: v})
	}
	sort.Slice(anoms, func(i, j int) bool { return anoms[i].Count > anoms[j].Count })

	var talkers []TalkerStat
	for _, v := range talkerMap {
		talkers = append(talkers, *v)
	}
	sort.Slice(talkers, func(i, j int) bool { return talkers[i].Bytes > talkers[j].Bytes })
	if len(talkers) > 10 {
		talkers = talkers[:10]
	}

	return Analytics{
		TotalPackets:  len(s.packets),
		TotalBytes:    s.totalBytes,
		TotalSessions: len(sessions),
		DurationSec:   durSec,
		Protocols:     protos,
		SessionStates: states,
		Anomalies:     anoms,
		TopTalkers:    talkers,
		Timeline:      buckets,
	}
}
