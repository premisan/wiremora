package session_test

import (
	"testing"

	"github.com/premisan/wireremora/internal/dissect"
	"github.com/premisan/wireremora/internal/filter"
	"github.com/premisan/wireremora/internal/pcapio"
	"github.com/premisan/wireremora/internal/search"
	"github.com/premisan/wireremora/internal/session"
)

func TestFullPipelineOnDemoPackets(t *testing.T) {
	raws := pcapio.GenerateTestPackets()
	tracker := session.NewTracker()

	var pkts []*dissect.Packet
	for i, r := range raws {
		p := dissect.Dissect(i+1, r)
		tracker.Track(p)
		pkts = append(pkts, p)
	}

	sessions := tracker.Sessions()
	if len(sessions) < 8 {
		t.Fatalf("expected at least 8 sessions, got %d", len(sessions))
	}

	var foundClosed, foundReset, foundEstablished, foundRetrans, foundTLS, foundWS bool
	for _, s := range sessions {
		switch s.State {
		case "CLOSED":
			foundClosed = true
		case "RESET":
			foundReset = true
		case "ESTABLISHED":
			foundEstablished = true
		}
		if s.RetransCount > 0 {
			foundRetrans = true
		}
		if s.Protocol == "TLS" && s.HostName == "api.example.test" {
			foundTLS = true
		}
		if s.Protocol == "WS" {
			foundWS = true
		}
	}

	if !foundClosed || !foundReset || !foundEstablished || !foundRetrans || !foundTLS || !foundWS {
		t.Fatalf("missing expected session traits: closed=%v reset=%v estab=%v retrans=%v tls=%v ws=%v",
			foundClosed, foundReset, foundEstablished, foundRetrans, foundTLS, foundWS)
	}

	// Verify session timeline elapsed time starts at 0 and increases with session packets
	for _, s := range sessions {
		det := session.BuildDetail(s, pkts, nil, 0, 500, 0, 200)
		if det == nil || len(det.Events) == 0 {
			t.Fatalf("session %d missing timeline events", s.ID)
		}
		if det.Events[0].SessionElapsedMs != 0 || det.Events[0].DeltaMs != 0 {
			t.Fatalf("session %d first event expected elapsed=0 delta=0, got elapsed=%v delta=%v",
				s.ID, det.Events[0].SessionElapsedMs, det.Events[0].DeltaMs)
		}
		if len(det.Events) > 1 && det.Events[len(det.Events)-1].SessionElapsedMs <= 0 {
			t.Fatalf("session %d expected positive final SessionElapsedMs, got %v",
				s.ID, det.Events[len(det.Events)-1].SessionElapsedMs)
		}
	}

	// Verify bidirectional semantic pairing (HTTP Req<->Res, DNS Query<->Answer, Retrans->Original)
	var hasHTTPPair, hasDNSPair, hasRetransPair bool
	for _, p := range pkts {
		if p.RelationType == "HTTP_REQ" && p.RelatedPacket > 0 {
			peer := pkts[p.RelatedPacket-1]
			if peer.RelationType == "HTTP_RES" && peer.RelatedPacket == p.ID {
				hasHTTPPair = true
			}
		}
		if p.RelationType == "DNS_QUERY" && p.RelatedPacket > 0 {
			peer := pkts[p.RelatedPacket-1]
			if peer.RelationType == "DNS_ANSWER" && peer.RelatedPacket == p.ID {
				hasDNSPair = true
			}
		}
		if p.RelationType == "RETRANS_OF" && p.RelatedPacket > 0 {
			hasRetransPair = true
		}
	}
	if !hasHTTPPair || !hasDNSPair || !hasRetransPair {
		t.Fatalf("expected semantic packet pairs: http=%v dns=%v retrans=%v", hasHTTPPair, hasDNSPair, hasRetransPair)
	}

	// Filter test
	expr, err := filter.Compile(`http && (http.status >= 500 || http.method == POST)`)
	if err != nil {
		t.Fatalf("compile filter failed: %v", err)
	}
	matched := 0
	for _, p := range pkts {
		s := tracker.GetSessionByID(p.SessionID)
		var ctx filter.Context
		if s != nil {
			ctx = filter.Context{SessionState: s.State, SessionHost: s.HostName}
		}
		if expr.Match(p, ctx) {
			matched++
		}
	}
	if matched < 3 {
		t.Fatalf("expected >= 3 matching HTTP packets, got %d", matched)
	}

	// Search test (Text, Regex, Hex)
	hits, err := search.Execute(pkts, search.Query{Pattern: "database_timeout", Mode: search.ModeText})
	if err != nil || len(hits) < 3 {
		t.Fatalf("expected >= 3 text hits for database_timeout, got %d (err=%v)", len(hits), err)
	}
	hexHits, err := search.Execute(pkts, search.Query{Pattern: "48 54 54 50 2f 31 2e 31", Mode: search.ModeHex})
	if err != nil || len(hexHits) < 4 {
		t.Fatalf("expected >= 4 hex hits for HTTP/1.1, got %d (err=%v)", len(hexHits), err)
	}
	reHits, err := search.Execute(pkts, search.Query{Pattern: `ORD-\d{4}`, Mode: search.ModeRegex})
	if err != nil || len(reHits) < 2 {
		t.Fatalf("expected >= 2 regex hits for ORD-\\d{4}, got %d (err=%v)", len(reHits), err)
	}
}
