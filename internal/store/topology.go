package store

import (
	"net"
	"sort"
	"strings"

	"github.com/premisan/wiremora/internal/filter"
)

// TopologyQuery configures filtering and limits for the topology graph endpoint.
type TopologyQuery struct {
	FilterExpr string
	Protocol   string
	Anomaly    bool
	MaxNodes   int
}

// TopologyNode represents a network host/endpoint observed in captured traffic.
type TopologyNode struct {
	ID           string   `json:"id"`
	Label        string   `json:"label"`
	IP           string   `json:"ip"`
	Hostnames    []string `json:"hostnames,omitempty"`
	Scope        string   `json:"scope"` // private, public, loopback, multicast, linklocal, other
	Role         string   `json:"role"`  // client, server, dns, gateway, peer
	PacketsIn    int      `json:"packetsIn"`
	PacketsOut   int      `json:"packetsOut"`
	BytesIn      int64    `json:"bytesIn"`
	BytesOut     int64    `json:"bytesOut"`
	SessionCount int      `json:"sessionCount"`
	AnomalyCount int      `json:"anomalyCount"`
	Protocols    []string `json:"protocols"`
	TopPorts     []int    `json:"topPorts,omitempty"`
	Degree       int      `json:"degree"`
}

// TopologyEdge aggregates bidirectional communication between two hosts.
type TopologyEdge struct {
	ID           string   `json:"id"`
	Source       string   `json:"source"`
	Target       string   `json:"target"`
	Packets      int      `json:"packets"`
	Bytes        int64    `json:"bytes"`
	PacketsS2T   int      `json:"packetsS2T"`
	PacketsT2S   int      `json:"packetsT2S"`
	BytesS2T     int64    `json:"bytesS2T"`
	BytesT2S     int64    `json:"bytesT2S"`
	Protocols    []string `json:"protocols"`
	PrimaryProto string   `json:"primaryProto"`
	Ports        []int    `json:"ports,omitempty"`
	SessionIDs   []int    `json:"sessionIds,omitempty"`
	SessionCount int      `json:"sessionCount"`
	AnomalyCount int      `json:"anomalyCount"`
	Anomalies    []string `json:"anomalies,omitempty"`
}

// TopologyData is the complete graph snapshot returned by GET /api/topology.
type TopologyData struct {
	TotalPackets int            `json:"totalPackets"`
	TotalBytes   int64          `json:"totalBytes"`
	TotalNodes   int            `json:"totalNodes"`
	TotalEdges   int            `json:"totalEdges"`
	Truncated    bool           `json:"truncated,omitempty"`
	Nodes        []TopologyNode `json:"nodes"`
	Edges        []TopologyEdge `json:"edges"`
	Protocols    []string       `json:"protocols"`
}

type nodeAccum struct {
	ip           string
	hostnames    map[string]struct{}
	packetsIn    int
	packetsOut   int
	bytesIn      int64
	bytesOut     int64
	anomalyCount int
	protoCounts  map[string]int
	portCounts   map[int]int
	sessions     map[int]struct{}
	clientSess   int
	serverSess   int
	dnsServer    bool
	arpSeen      bool
}

type edgeAccum struct {
	a            string
	b            string
	packetsA2B   int
	packetsB2A   int
	bytesA2B     int64
	bytesB2A     int64
	protoCounts  map[string]int
	portCounts   map[int]int
	sessions     map[int]struct{}
	anomalyCount int
	anomalies    map[string]struct{}
	orientVotes  int // > 0 favors a->b, < 0 favors b->a
}

// Topology builds a host-to-host communication graph from stored packets and sessions.
func (s *Store) Topology(q TopologyQuery) (*TopologyData, error) {
	expr, err := filter.Compile(q.FilterExpr)
	if err != nil {
		return nil, err
	}
	maxNodes := q.MaxNodes
	if maxNodes <= 0 {
		maxNodes = 120
	}
	if maxNodes > 500 {
		maxNodes = 500
	}

	s.mu.RLock()
	defer s.mu.RUnlock()

	// Collect DNS / TLS / HTTP hostname mappings across all packets so hostnames remain
	// enriched even when filtering to a single protocol like TCP or ICMP.
	globalHostnames := make(map[string]map[string]struct{})
	addHostname := func(ip, host string) {
		ip = strings.TrimSpace(ip)
		host = cleanHostname(host)
		if ip == "" || host == "" || net.ParseIP(host) != nil {
			return
		}
		m, ok := globalHostnames[ip]
		if !ok {
			m = make(map[string]struct{})
			globalHostnames[ip] = m
		}
		m[host] = struct{}{}
	}

	allProtoCounts := make(map[string]int)
	for _, p := range s.packets {
		if p.Protocol != "" {
			allProtoCounts[p.Protocol]++
		}
		if p.TLS != nil && p.TLS.SNI != "" && p.DstIP != "" {
			addHostname(p.DstIP, p.TLS.SNI)
		}
		if p.HTTP != nil && p.HTTP.IsRequest && p.HTTP.Host != "" && p.DstIP != "" {
			addHostname(p.DstIP, p.HTTP.Host)
		}
		if p.DNS != nil && p.DNS.IsResponse {
			for _, ans := range p.DNS.Answers {
				if domain, resolvedIP := parseDNSAnswerIP(ans); domain != "" && resolvedIP != "" {
					addHostname(resolvedIP, domain)
				}
			}
		}
	}

	nodesMap := make(map[string]*nodeAccum)
	edgesMap := make(map[string]*edgeAccum)
	getNode := func(ip string) *nodeAccum {
		n, ok := nodesMap[ip]
		if !ok {
			n = &nodeAccum{
				ip:          ip,
				hostnames:   make(map[string]struct{}),
				protoCounts: make(map[string]int),
				portCounts:  make(map[int]int),
				sessions:    make(map[int]struct{}),
			}
			if hm, exists := globalHostnames[ip]; exists {
				for h := range hm {
					n.hostnames[h] = struct{}{}
				}
			}
			nodesMap[ip] = n
		}
		return n
	}

	pq := PacketQuery{
		FilterExpr: q.FilterExpr,
		Protocol:   q.Protocol,
		Anomaly:    q.Anomaly,
	}

	totalPackets := 0
	var totalBytes int64
	seenSessions := make(map[int]struct{})

	for _, p := range s.packets {
		if !s.matchPacketQuery(p, pq, expr) {
			continue
		}
		src := strings.TrimSpace(p.SrcIP)
		dst := strings.TrimSpace(p.DstIP)
		if src == "" || dst == "" {
			continue
		}

		totalPackets++
		pktBytes := int64(p.OriginalLen)
		totalBytes += pktBytes

		sn := getNode(src)
		dn := getNode(dst)

		sn.packetsOut++
		sn.bytesOut += pktBytes
		dn.packetsIn++
		dn.bytesIn += pktBytes

		proto := p.Protocol
		if proto == "" {
			proto = p.Transport
		}
		if proto != "" {
			sn.protoCounts[proto]++
			dn.protoCounts[proto]++
		}

		if p.Protocol == "ARP" || p.Transport == "ARP" {
			sn.arpSeen = true
			dn.arpSeen = true
		}
		if p.DNS != nil && p.DNS.IsResponse {
			sn.dnsServer = true
		} else if p.DstPort == 53 {
			dn.dnsServer = true
		}

		if p.DstPort > 0 && isLikelyServicePort(p.DstPort, p.SrcPort) {
			dn.portCounts[int(p.DstPort)]++
		} else if p.SrcPort > 0 && isLikelyServicePort(p.SrcPort, p.DstPort) {
			sn.portCounts[int(p.SrcPort)]++
		}

		if len(p.Anomalies) > 0 {
			sn.anomalyCount += len(p.Anomalies)
			dn.anomalyCount += len(p.Anomalies)
		}

		if p.SessionID > 0 {
			sn.sessions[p.SessionID] = struct{}{}
			dn.sessions[p.SessionID] = struct{}{}
			seenSessions[p.SessionID] = struct{}{}
		}

		// Canonical edge key (skip pure self-loops on identical IP? Keep non-self edges only for clean graph)
		if src == dst {
			continue
		}
		a, b := src, dst
		forward := true
		if a > b {
			a, b = b, a
			forward = false
		}
		ekey := a + "<->" + b
		ed, ok := edgesMap[ekey]
		if !ok {
			ed = &edgeAccum{
				a:           a,
				b:           b,
				protoCounts: make(map[string]int),
				portCounts:  make(map[int]int),
				sessions:    make(map[int]struct{}),
				anomalies:   make(map[string]struct{}),
			}
			edgesMap[ekey] = ed
		}
		if forward {
			ed.packetsA2B++
			ed.bytesA2B += pktBytes
		} else {
			ed.packetsB2A++
			ed.bytesB2A += pktBytes
		}
		if proto != "" {
			ed.protoCounts[proto]++
		}
		if p.DstPort > 0 && isLikelyServicePort(p.DstPort, p.SrcPort) {
			ed.portCounts[int(p.DstPort)]++
			if forward {
				ed.orientVotes++
			} else {
				ed.orientVotes--
			}
		} else if p.SrcPort > 0 && isLikelyServicePort(p.SrcPort, p.DstPort) {
			ed.portCounts[int(p.SrcPort)]++
			if forward {
				ed.orientVotes--
			} else {
				ed.orientVotes++
			}
		}
		if p.Direction == "c2s" {
			if forward {
				ed.orientVotes += 2
			} else {
				ed.orientVotes -= 2
			}
		} else if p.Direction == "s2c" {
			if forward {
				ed.orientVotes -= 2
			} else {
				ed.orientVotes += 2
			}
		}
		if p.SessionID > 0 {
			ed.sessions[p.SessionID] = struct{}{}
		}
		if len(p.Anomalies) > 0 {
			ed.anomalyCount += len(p.Anomalies)
			for _, an := range p.Anomalies {
				ed.anomalies[an] = struct{}{}
			}
		}
	}

	// Enrich client/server role counts from tracked sessions
	for sid := range seenSessions {
		sess := s.tracker.GetSessionByID(sid)
		if sess == nil {
			continue
		}
		if cn, ok := nodesMap[sess.ClientIP]; ok {
			cn.clientSess++
		}
		if sn, ok := nodesMap[sess.ServerIP]; ok {
			sn.serverSess++
			if sess.ServerPort == 53 {
				sn.dnsServer = true
			}
		}
	}

	// Build full node list and sort by total traffic so capping retains the most significant nodes
	allNodes := make([]*nodeAccum, 0, len(nodesMap))
	for _, n := range nodesMap {
		allNodes = append(allNodes, n)
	}
	sort.Slice(allNodes, func(i, j int) bool {
		bi := allNodes[i].bytesIn + allNodes[i].bytesOut
		bj := allNodes[j].bytesIn + allNodes[j].bytesOut
		if bi != bj {
			return bi > bj
		}
		pi := allNodes[i].packetsIn + allNodes[i].packetsOut
		pj := allNodes[j].packetsIn + allNodes[j].packetsOut
		if pi != pj {
			return pi > pj
		}
		return allNodes[i].ip < allNodes[j].ip
	})

	totalNodes := len(allNodes)
	truncated := false
	if len(allNodes) > maxNodes {
		allNodes = allNodes[:maxNodes]
		truncated = true
	}

	kept := make(map[string]struct{}, len(allNodes))
	for _, n := range allNodes {
		kept[n.ip] = struct{}{}
	}

	// Filter edges to kept nodes and compute degree
	degree := make(map[string]int, len(kept))
	edges := make([]TopologyEdge, 0, len(edgesMap))
	totalEdges := len(edgesMap)
	for _, ed := range edgesMap {
		if _, okA := kept[ed.a]; !okA {
			continue
		}
		if _, okB := kept[ed.b]; !okB {
			continue
		}
		degree[ed.a]++
		degree[ed.b]++

		src, dst := ed.a, ed.b
		pktsS2T, pktsT2S := ed.packetsA2B, ed.packetsB2A
		bytesS2T, bytesT2S := ed.bytesA2B, ed.bytesB2A
		if ed.orientVotes < 0 {
			src, dst = ed.b, ed.a
			pktsS2T, pktsT2S = ed.packetsB2A, ed.packetsA2B
			bytesS2T, bytesT2S = ed.bytesB2A, ed.bytesA2B
		}

		protos := sortedKeysByCount(ed.protoCounts)
		primaryProto := choosePrimaryProtocol(ed.protoCounts)
		ports := topIntsByCount(ed.portCounts, 6)

		sessionIDs := make([]int, 0, len(ed.sessions))
		for sid := range ed.sessions {
			sessionIDs = append(sessionIDs, sid)
		}
		sort.Ints(sessionIDs)
		sessCount := len(sessionIDs)
		if len(sessionIDs) > 20 {
			sessionIDs = sessionIDs[:20]
		}

		anoms := make([]string, 0, len(ed.anomalies))
		for an := range ed.anomalies {
			anoms = append(anoms, an)
		}
		sort.Strings(anoms)

		edges = append(edges, TopologyEdge{
			ID:           src + "<->" + dst,
			Source:       src,
			Target:       dst,
			Packets:      pktsS2T + pktsT2S,
			Bytes:        bytesS2T + bytesT2S,
			PacketsS2T:   pktsS2T,
			PacketsT2S:   pktsT2S,
			BytesS2T:     bytesS2T,
			BytesT2S:     bytesT2S,
			Protocols:    protos,
			PrimaryProto: primaryProto,
			Ports:        ports,
			SessionIDs:   sessionIDs,
			SessionCount: sessCount,
			AnomalyCount: ed.anomalyCount,
			Anomalies:    anoms,
		})
	}
	sort.Slice(edges, func(i, j int) bool {
		if edges[i].Bytes != edges[j].Bytes {
			return edges[i].Bytes > edges[j].Bytes
		}
		if edges[i].Packets != edges[j].Packets {
			return edges[i].Packets > edges[j].Packets
		}
		return edges[i].ID < edges[j].ID
	})

	nodes := make([]TopologyNode, 0, len(allNodes))
	for _, n := range allNodes {
		hosts := make([]string, 0, len(n.hostnames))
		for h := range n.hostnames {
			hosts = append(hosts, h)
		}
		sort.Strings(hosts)

		label := n.ip
		if len(hosts) > 0 {
			label = hosts[0]
		}

		scope := classifyIPScope(n.ip)
		role := inferNodeRole(n, scope)

		nodes = append(nodes, TopologyNode{
			ID:           n.ip,
			Label:        label,
			IP:           n.ip,
			Hostnames:    hosts,
			Scope:        scope,
			Role:         role,
			PacketsIn:    n.packetsIn,
			PacketsOut:   n.packetsOut,
			BytesIn:      n.bytesIn,
			BytesOut:     n.bytesOut,
			SessionCount: len(n.sessions),
			AnomalyCount: n.anomalyCount,
			Protocols:    sortedKeysByCount(n.protoCounts),
			TopPorts:     topIntsByCount(n.portCounts, 6),
			Degree:       degree[n.ip],
		})
	}

	return &TopologyData{
		TotalPackets: totalPackets,
		TotalBytes:   totalBytes,
		TotalNodes:   totalNodes,
		TotalEdges:   totalEdges,
		Truncated:    truncated,
		Nodes:        nodes,
		Edges:        edges,
		Protocols:    sortedKeysByCount(allProtoCounts),
	}, nil
}

func cleanHostname(h string) string {
	h = strings.TrimSpace(h)
	h = strings.TrimSuffix(h, ".")
	if h == "" {
		return ""
	}
	// Strip :port from HTTP Host headers (handle IPv6 brackets safely)
	if !strings.HasPrefix(h, "[") {
		if idx := strings.LastIndexByte(h, ':'); idx > 0 && strings.IndexByte(h, ':') == idx {
			h = h[:idx]
		}
	}
	return strings.ToLower(strings.TrimSpace(h))
}

func parseDNSAnswerIP(ans string) (string, string) {
	// Expected format from dissect: "<name> <TYPE> <value> (TTL <n>s)"
	fields := strings.Fields(ans)
	if len(fields) < 3 {
		return "", ""
	}
	rtype := strings.ToUpper(fields[1])
	if rtype != "A" && rtype != "AAAA" {
		return "", ""
	}
	ip := net.ParseIP(fields[2])
	if ip == nil {
		return "", ""
	}
	return cleanHostname(fields[0]), ip.String()
}

func isLikelyServicePort(candidate, other uint16) bool {
	if candidate == 0 {
		return false
	}
	if candidate <= 1024 || candidate == 3306 || candidate == 5432 || candidate == 6379 ||
		candidate == 8000 || candidate == 8080 || candidate == 8443 || candidate == 9000 || candidate == 9090 {
		return other == 0 || candidate < other
	}
	return other >= 32768 && candidate < 32768
}

func classifyIPScope(raw string) string {
	ip := net.ParseIP(raw)
	if ip == nil {
		return "other"
	}
	if ip.IsLoopback() {
		return "loopback"
	}
	if ip.IsMulticast() {
		return "multicast"
	}
	if ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
		return "linklocal"
	}
	if ip.IsPrivate() {
		return "private"
	}
	return "public"
}

func inferNodeRole(n *nodeAccum, scope string) string {
	if n.dnsServer {
		return "dns"
	}
	// Gateway heuristic: ARP responder or .1 / .254 host with ARP traffic
	if n.arpSeen && n.serverSess == 0 && n.clientSess == 0 {
		return "gateway"
	}
	if ip4 := net.ParseIP(n.ip).To4(); ip4 != nil && n.arpSeen && (ip4[3] == 1 || ip4[3] == 254) && n.clientSess == 0 {
		return "gateway"
	}
	if n.serverSess > 0 && n.clientSess == 0 {
		return "server"
	}
	if n.clientSess > 0 && n.serverSess == 0 {
		return "client"
	}
	if n.serverSess > n.clientSess*2 {
		return "server"
	}
	if n.clientSess > n.serverSess*2 {
		return "client"
	}
	if len(n.portCounts) > 0 && scope == "public" {
		return "server"
	}
	return "peer"
}

func choosePrimaryProtocol(counts map[string]int) string {
	// Prefer application-layer protocols over generic TCP/UDP when present
	bestApp := ""
	bestAppCount := 0
	bestAny := ""
	bestAnyCount := 0
	for p, c := range counts {
		if c > bestAnyCount || (c == bestAnyCount && p < bestAny) {
			bestAny = p
			bestAnyCount = c
		}
		up := strings.ToUpper(p)
		if up != "TCP" && up != "UDP" && up != "IP" && up != "IPV4" && up != "IPV6" && up != "RAW" {
			if c > bestAppCount || (c == bestAppCount && p < bestApp) {
				bestApp = p
				bestAppCount = c
			}
		}
	}
	if bestApp != "" {
		return bestApp
	}
	return bestAny
}

func sortedKeysByCount(m map[string]int) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	return keys
}

func topIntsByCount(m map[int]int, limit int) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Slice(keys, func(i, j int) bool {
		if m[keys[i]] != m[keys[j]] {
			return m[keys[i]] > m[keys[j]]
		}
		return keys[i] < keys[j]
	})
	if len(keys) > limit {
		keys = keys[:limit]
	}
	return keys
}
