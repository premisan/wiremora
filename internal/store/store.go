package store

import (
	"bytes"
	"fmt"
	"io"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/premisan/wireremora/internal/capture"
	"github.com/premisan/wireremora/internal/dissect"
	"github.com/premisan/wireremora/internal/filter"
	"github.com/premisan/wireremora/internal/pcapio"
	"github.com/premisan/wireremora/internal/search"
	"github.com/premisan/wireremora/internal/session"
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
	TotalPackets    int               `json:"totalPackets"`
	TotalBytes      int64             `json:"totalBytes"`
	TotalSessions   int               `json:"totalSessions"`
	DurationSec     float64           `json:"durationSec"`
	Protocols       []KVCount         `json:"protocols"`
	SessionStates   []KVCount         `json:"sessionStates"`
	Anomalies       []KVCount         `json:"anomalies"`
	TopTalkers      []TalkerStat      `json:"topTalkers"`
	Timeline        []TimelineBucket  `json:"timeline"`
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
	RelSec   float64 `json:"relSec"`
	Packets  int     `json:"packets"`
	Bytes    int64   `json:"bytes"`
	Anomalies int    `json:"anomalies"`
}

// Store holds all packets, tracked sessions, live capture state, and SSE subscribers.
type Store struct {
	mu          sync.RWMutex
	packets     []*dissect.Packet
	raws        []*pcapio.RawPacket
	tracker     *session.Tracker
	sourceName  string
	sourceKind  string // "empty", "file", "live", "stdin"
	linkType    uint32
	totalBytes  int64
	maxPackets  int
	live        *capture.LiveSession
	tshark      capture.TSharkStatus
	subs        map[chan Event]struct{}
	batchMu     sync.Mutex
	pendingPkts []dissect.PacketSummary
}

// New creates a new thread-safe packet Store.
func New(maxPackets int) *Store {
	if maxPackets <= 0 {
		maxPackets = 100000
	}
	s := &Store{
		tracker:    session.NewTracker(),
		sourceName: "Empty",
		sourceKind: "empty",
		linkType:   pcapio.LinkTypeEthernet,
		maxPackets: maxPackets,
		live:       capture.NewLiveSession(),
		tshark:     capture.DetectTShark(),
		subs:       make(map[chan Event]struct{}),
	}
	go s.flushLoop()
	return s
}

func (s *Store) flushLoop() {
	ticker := time.NewTicker(120 * time.Millisecond)
	defer ticker.Stop()
	for range ticker.C {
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
			// Drop if slow consumer
		}
	}
}

// Status returns a snapshot of the engine status.
type StatusSnapshot struct {
	SourceName   string               `json:"sourceName"`
	SourceKind   string               `json:"sourceKind"`
	PacketCount  int                  `json:"packetCount"`
	SessionCount int                  `json:"sessionCount"`
	MarkedCount  int                  `json:"markedCount"`
	MarkedIDs    []int                `json:"markedIds,omitempty"`
	TotalBytes   int64                `json:"totalBytes"`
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
		PacketCount:  len(s.packets),
		SessionCount: len(s.tracker.Sessions()),
		MarkedCount:  len(markedIDs),
		MarkedIDs:    markedIDs,
		TotalBytes:   s.totalBytes,
		Live:         s.live.Status(),
		TShark:       s.tshark,
	}
}

// Clear resets the store, updates source metadata, and notifies subscribers.
func (s *Store) Clear(sourceName, sourceKind string) {
	if sourceKind == "" {
		sourceKind = "empty"
	}
	s.mu.Lock()
	s.packets = nil
	s.raws = nil
	s.tracker.Reset()
	s.totalBytes = 0
	s.sourceName = sourceName
	s.sourceKind = sourceKind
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
	s.raws = nil
	s.tracker.Reset()
	s.totalBytes = 0
	name := s.sourceName
	kind := s.sourceKind
	s.mu.Unlock()

	s.batchMu.Lock()
	s.pendingPkts = nil
	s.batchMu.Unlock()

	s.broadcast(Event{Type: EventReset, Payload: map[string]any{"sourceName": name, "sourceKind": kind}})
	s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
}

// AddRawPacket dissects and appends a single raw packet (safe for streaming/live capture).
func (s *Store) AddRawPacket(raw *pcapio.RawPacket, streamNotify bool) *dissect.Packet {
	s.mu.Lock()
	if len(s.packets) >= s.maxPackets {
		s.mu.Unlock()
		return nil
	}
	id := len(s.packets) + 1
	pkt := dissect.Dissect(id, raw)
	applyRawCommentToPacket(pkt, raw.Comment)
	s.tracker.Track(pkt)
	s.packets = append(s.packets, pkt)
	s.raws = append(s.raws, raw)
	s.totalBytes += int64(raw.OriginalLen)
	if id == 1 {
		s.linkType = raw.LinkType
	}
	summary := pkt.Summary()
	s.mu.Unlock()

	if streamNotify {
		s.batchMu.Lock()
		s.pendingPkts = append(s.pendingPkts, summary)
		s.batchMu.Unlock()
	}
	return pkt
}

// LoadPCAPStream reads all packets from a PCAP/PCAPNG io.Reader and replaces current capture.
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
		s.AddRawPacket(raw, false)
		count++
		if count >= s.maxPackets {
			break
		}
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

// StopLive halts any running live capture.
func (s *Store) StopLive() {
	s.live.Stop()
	s.broadcast(Event{Type: EventStatus, Payload: s.Status()})
}

// QueryPackets returns filtered packet summaries with pagination.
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

func (s *Store) QueryPackets(q PacketQuery) (*PacketQueryResult, error) {
	expr, err := filter.Compile(q.FilterExpr)
	if err != nil {
		return nil, err
	}
	if q.Limit <= 0 {
		q.Limit = 2000
	}
	if q.Offset < 0 {
		q.Offset = 0
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	total := len(s.packets)
	matched := 0
	out := make([]dissect.PacketSummary, 0, min(q.Limit, total))

	for _, p := range s.packets {
		if q.SessionID > 0 && p.SessionID != q.SessionID {
			continue
		}
		if q.Protocol != "" && !strings.EqualFold(p.Protocol, q.Protocol) && !strings.EqualFold(p.Transport, q.Protocol) {
			continue
		}
		if q.Anomaly && len(p.Anomalies) == 0 {
			continue
		}
		if q.Marked && !p.Marked {
			continue
		}
		var ctx filter.Context
		if sess := s.tracker.GetSessionByID(p.SessionID); sess != nil {
			ctx.SessionState = sess.State
			ctx.SessionHost = sess.HostName
		}
		if !expr.Match(p, ctx) {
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

// PacketDetail extends dissect.Packet with raw hex bytes and session context for the UI inspector.
type PacketDetail struct {
	*dissect.Packet
	RawBytes        []int  `json:"rawBytes"`
	SessionState    string `json:"sessionState,omitempty"`
	SessionHost     string `json:"sessionHost,omitempty"`
	SessionPackets  int    `json:"sessionPackets,omitempty"`
	NextInSession   int    `json:"nextInSession,omitempty"`
	PrevInSession   int    `json:"prevInSession,omitempty"`
}

// GetPacket returns full details for a single packet ID (1-based).
func (s *Store) GetPacket(id int) *PacketDetail {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if id < 1 || id > len(s.packets) {
		return nil
	}
	p := s.packets[id-1]
	rawInts := make([]int, len(p.Raw))
	for i, b := range p.Raw {
		rawInts[i] = int(b)
	}
	det := &PacketDetail{
		Packet:   p,
		RawBytes: rawInts,
	}
	if sess := s.tracker.GetSessionByID(p.SessionID); sess != nil {
		det.SessionState = sess.State
		det.SessionHost = sess.HostName
		det.SessionPackets = sess.PacketCount
		for idx, pid := range sess.PacketIDs {
			if pid == p.ID {
				if idx > 0 {
					det.PrevInSession = sess.PacketIDs[idx-1]
				}
				if idx+1 < len(sess.PacketIDs) {
					det.NextInSession = sess.PacketIDs[idx+1]
				}
				break
			}
		}
	}
	return det
}

// DeepDissectPacket invokes tshark on the requested packet ID.
func (s *Store) DeepDissectPacket(id int) ([]dissect.Layer, error) {
	s.mu.RLock()
	if id < 1 || id > len(s.raws) {
		s.mu.RUnlock()
		return nil, fmt.Errorf("packet %d not found", id)
	}
	raw := s.raws[id-1]
	s.mu.RUnlock()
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

// GetSession returns full details (including sequence timeline & follow-stream chunks) for a session ID.
func (s *Store) GetSession(id int) *session.SessionDetail {
	s.mu.RLock()
	defer s.mu.RUnlock()
	det := s.tracker.GetSession(id)
	if det == nil {
		return nil
	}
	events := make([]session.TimelineEvent, len(det.Events))
	copy(events, det.Events)
	for i := range events {
		pid := events[i].PacketID
		if pid >= 1 && pid <= len(s.packets) {
			events[i].Marked = s.packets[pid-1].Marked
			events[i].MarkNote = s.packets[pid-1].MarkNote
		}
	}
	return &session.SessionDetail{
		Session: det.Session,
		Events:  events,
		Chunks:  det.Chunks,
	}
}

// Search executes a payload/message search across stored packets.
func (s *Store) Search(q search.Query) ([]search.Hit, error) {
	s.mu.RLock()
	pkts := make([]*dissect.Packet, len(s.packets))
	copy(pkts, s.packets)
	s.mu.RUnlock()
	return search.Execute(pkts, q)
}

const markCommentPrefix = "[wireremora:mark]"

func applyRawCommentToPacket(pkt *dissect.Packet, comment string) {
	c := strings.TrimSpace(comment)
	if c == "" {
		return
	}
	pkt.Marked = true
	if strings.HasPrefix(c, markCommentPrefix) {
		pkt.MarkNote = strings.TrimSpace(strings.TrimPrefix(c, markCommentPrefix))
	} else {
		// Preserve native Wireshark PCAPNG packet comments as marker notes too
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

// ExportCapture serializes matching (or all) packets into PCAPNG (preserving markers/notes) or classic PCAP.
func (s *Store) ExportCapture(filterExpr string, sessionID int, format string) ([]byte, error) {
	expr, err := filter.Compile(filterExpr)
	if err != nil {
		return nil, err
	}
	s.mu.RLock()
	var selected []*pcapio.RawPacket
	lt := s.linkType
	for i, p := range s.packets {
		if sessionID > 0 && p.SessionID != sessionID {
			continue
		}
		var ctx filter.Context
		if sess := s.tracker.GetSessionByID(p.SessionID); sess != nil {
			ctx.SessionState = sess.State
			ctx.SessionHost = sess.HostName
		}
		if !expr.Match(p, ctx) {
			continue
		}
		rawCopy := *s.raws[i]
		rawCopy.Comment = encodePacketComment(p)
		selected = append(selected, &rawCopy)
	}
	s.mu.RUnlock()

	var buf bytes.Buffer
	if strings.EqualFold(format, "pcap") {
		if err := pcapio.WritePCAP(&buf, lt, selected); err != nil {
			return nil, err
		}
	} else {
		if err := pcapio.WritePCAPNG(&buf, lt, selected); err != nil {
			return nil, err
		}
	}
	return buf.Bytes(), nil
}

// ExportPCAP serializes matching (or all) packets into classic PCAP bytes.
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
	for i := range buckets {
		buckets[i].RelSec = float64(i) * bucketWidth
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
