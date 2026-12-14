package ipinfo

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/bits"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// Info holds concise WHOIS/RDAP ownership metadata for a public IP address.
type Info struct {
	IP      string `json:"ip"`
	Public  bool   `json:"public"`
	Found   bool   `json:"found"`
	Country string `json:"country,omitempty"`
	Org     string `json:"org,omitempty"`
	NetName string `json:"netName,omitempty"`
	CIDR    string `json:"cidr,omitempty"`
	RIR     string `json:"rir,omitempty"`
	Handle  string `json:"handle,omitempty"`
	Source  string `json:"source,omitempty"` // "rdap", "whois", "rdap+whois"
	Cached  bool   `json:"cached,omitempty"`
	Error   string `json:"error,omitempty"`
}

const (
	defaultRDAPBaseURL  = "https://rdap.org/ip/"
	defaultIANAWhois    = "whois.iana.org"
	defaultTimeout      = 4 * time.Second
	positiveCacheTTL    = 24 * time.Hour
	negativeCacheTTL    = 5 * time.Minute
	maxCacheEntries     = 4096
	maxConcurrentLookup = 8
	maxRDAPBodyBytes    = 512 * 1024 // 512 KiB safety cap
	maxWhoisBodyBytes   = 128 * 1024 // 128 KiB safety cap
)

type cacheEntry struct {
	info      Info
	expiresAt time.Time
}

type inflightCall struct {
	done chan struct{}
	info Info
}

// Lookup resolves and caches public IP ownership details using RDAP with WHOIS fallback.
type Lookup struct {
	httpClient   *http.Client
	rdapBaseURL  string
	ianaWhois    string
	whoisDialer  func(ctx context.Context, addr string) (net.Conn, error)
	timeout      time.Duration
	sem          chan struct{}

	mu       sync.Mutex
	cache    map[string]cacheEntry
	inflight map[string]*inflightCall
}

// New creates a Lookup service with sensible timeouts, caching, and concurrency caps.
func New() *Lookup {
	transport := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 3 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		TLSHandshakeTimeout:   3 * time.Second,
		ResponseHeaderTimeout: 3 * time.Second,
		MaxIdleConns:          16,
		IdleConnTimeout:       60 * time.Second,
	}
	return &Lookup{
		httpClient: &http.Client{
			Transport: transport,
			Timeout:   defaultTimeout,
		},
		rdapBaseURL: defaultRDAPBaseURL,
		ianaWhois:   defaultIANAWhois,
		whoisDialer: func(ctx context.Context, addr string) (net.Conn, error) {
			return (&net.Dialer{Timeout: 3 * time.Second}).DialContext(ctx, "tcp", addr)
		},
		timeout:     defaultTimeout,
		sem:         make(chan struct{}, maxConcurrentLookup),
		cache:       make(map[string]cacheEntry),
		inflight:    make(map[string]*inflightCall),
	}
}

// IsPublicIP reports whether ip is a globally routable public IP address.
func IsPublicIP(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() ||
		ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return false
	}
	if v4 := ip.To4(); v4 != nil {
		// 0.0.0.0/8 ("this" network)
		if v4[0] == 0 {
			return false
		}
		// 100.64.0.0/10 (Carrier-Grade NAT, RFC 6598)
		if v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
			return false
		}
		// 192.0.0.0/24 (IETF Protocol Assignments)
		if v4[0] == 192 && v4[1] == 0 && v4[2] == 0 {
			return false
		}
		// 192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24 (TEST-NET)
		if (v4[0] == 192 && v4[1] == 0 && v4[2] == 2) ||
			(v4[0] == 198 && v4[1] == 51 && v4[2] == 100) ||
			(v4[0] == 203 && v4[1] == 0 && v4[2] == 113) {
			return false
		}
		// 198.18.0.0/15 (Benchmarking)
		if v4[0] == 198 && (v4[1] == 18 || v4[1] == 19) {
			return false
		}
		// 240.0.0.0/4 (Reserved & Broadcast 255.255.255.255)
		if v4[0] >= 240 {
			return false
		}
		return true
	}
	// IPv6 documentation prefix 2001:db8::/32
	if len(ip) == net.IPv6len && ip[0] == 0x20 && ip[1] == 0x01 && ip[2] == 0x0d && ip[3] == 0xb8 {
		return false
	}
	return true
}

// Query looks up ownership details for rawIP. Non-public IPs return immediately without network I/O.
func (l *Lookup) Query(ctx context.Context, rawIP string) (Info, error) {
	ip := net.ParseIP(strings.TrimSpace(rawIP))
	if ip == nil {
		return Info{}, fmt.Errorf("invalid IP address: %q", rawIP)
	}
	canonical := ip.String()
	if !IsPublicIP(ip) {
		return Info{IP: canonical, Public: false, Found: false}, nil
	}

	now := time.Now()
	l.mu.Lock()
	if ent, ok := l.cache[canonical]; ok && now.Before(ent.expiresAt) {
		l.mu.Unlock()
		res := ent.info
		res.Cached = true
		return res, nil
	}
	if call, ok := l.inflight[canonical]; ok {
		l.mu.Unlock()
		select {
		case <-call.done:
			res := call.info
			res.Cached = true
			return res, nil
		case <-ctx.Done():
			return Info{IP: canonical, Public: true, Error: ctx.Err().Error()}, nil
		}
	}
	call := &inflightCall{done: make(chan struct{})}
	l.inflight[canonical] = call
	l.mu.Unlock()

	info := l.fetchUncached(ctx, canonical)

	l.mu.Lock()
	delete(l.inflight, canonical)
	// Only cache completed lookups (not caller-cancelled context errors).
	if !errors.Is(ctx.Err(), context.Canceled) {
		ttl := positiveCacheTTL
		if !info.Found {
			ttl = negativeCacheTTL
		}
		if len(l.cache) >= maxCacheEntries {
			l.evictExpiredLocked(time.Now())
		}
		l.cache[canonical] = cacheEntry{
			info:      info,
			expiresAt: time.Now().Add(ttl),
		}
	}
	call.info = info
	close(call.done)
	l.mu.Unlock()

	return info, nil
}

func (l *Lookup) evictExpiredLocked(now time.Time) {
	for k, v := range l.cache {
		if now.After(v.expiresAt) {
			delete(l.cache, k)
		}
	}
	if len(l.cache) >= maxCacheEntries {
		// Drop arbitrary entries to keep memory strictly bounded.
		n := len(l.cache) - maxCacheEntries/2
		for k := range l.cache {
			delete(l.cache, k)
			n--
			if n <= 0 {
				break
			}
		}
	}
}

func (l *Lookup) fetchUncached(ctx context.Context, ip string) Info {
	// Acquire concurrency slot so rapid user navigation cannot fan out unbounded sockets.
	select {
	case l.sem <- struct{}{}:
		defer func() { <-l.sem }()
	case <-ctx.Done():
		return Info{IP: ip, Public: true, Error: ctx.Err().Error()}
	}

	lookupCtx, cancel := context.WithTimeout(ctx, l.timeout)
	defer cancel()

	info, port43, rdapErr := l.fetchRDAP(lookupCtx, ip)

	// Supplement with WHOIS if RDAP failed or left key organization/country fields missing.
	needWhois := rdapErr != nil || (info.Org == "" && info.Country == "") || (info.Org == "" && port43 != "")
	if needWhois && lookupCtx.Err() == nil {
		wInfo, wErr := l.fetchWhois(lookupCtx, ip, port43)
		if wErr == nil && wInfo.Found {
			if info.Found {
				info = mergeInfo(info, wInfo)
				info.Source = "rdap+whois"
			} else {
				info = wInfo
				info.Source = "whois"
			}
			rdapErr = nil
		} else if rdapErr != nil && !info.Found {
			info = Info{
				IP:     ip,
				Public: true,
				Found:  false,
				Error:  rdapErr.Error(),
			}
		}
	}

	if info.IP == "" {
		info.IP = ip
	}
	info.Public = true
	return info
}

func mergeInfo(primary, secondary Info) Info {
	if primary.Country == "" {
		primary.Country = secondary.Country
	}
	if primary.Org == "" {
		primary.Org = secondary.Org
	}
	if primary.NetName == "" {
		primary.NetName = secondary.NetName
	}
	if primary.CIDR == "" {
		primary.CIDR = secondary.CIDR
	}
	if primary.RIR == "" {
		primary.RIR = secondary.RIR
	}
	if primary.Handle == "" {
		primary.Handle = secondary.Handle
	}
	primary.Found = primary.Found || secondary.Found
	return primary
}

// --- RDAP client & parser ---

type rdapResponse struct {
	Handle       string       `json:"handle"`
	StartAddress string       `json:"startAddress"`
	EndAddress   string       `json:"endAddress"`
	Name         string       `json:"name"`
	Type         string       `json:"type"`
	Country      string       `json:"country"`
	Port43       string       `json:"port43"`
	CIDRs        []rdapCIDR   `json:"cidr0_cidrs"`
	Entities     []rdapEntity `json:"entities"`
	Remarks      []rdapRemark `json:"remarks"`
}

type rdapCIDR struct {
	V4Prefix string `json:"v4prefix"`
	V6Prefix string `json:"v6prefix"`
	Length   int    `json:"length"`
}

type rdapEntity struct {
	Handle     string       `json:"handle"`
	Roles      []string     `json:"roles"`
	VCardArray []any        `json:"vcardArray"`
	Entities   []rdapEntity `json:"entities"`
}

type rdapRemark struct {
	Title       string   `json:"title"`
	Description []string `json:"description"`
}

func (l *Lookup) fetchRDAP(ctx context.Context, ip string) (Info, string, error) {
	reqURL := strings.TrimRight(l.rdapBaseURL, "/") + "/" + url.PathEscape(ip)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, reqURL, nil)
	if err != nil {
		return Info{}, "", err
	}
	req.Header.Set("Accept", "application/rdap+json, application/json")
	req.Header.Set("User-Agent", "Wiremora/1.0")

	resp, err := l.httpClient.Do(req)
	if err != nil {
		return Info{}, "", err
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return Info{}, "", fmt.Errorf("rdap http %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, maxRDAPBodyBytes))
	if err != nil {
		return Info{}, "", err
	}

	finalHost := ""
	if resp.Request != nil && resp.Request.URL != nil {
		finalHost = resp.Request.URL.Hostname()
	}
	info, port43, err := parseRDAP(ip, body, finalHost)
	return info, port43, err
}

func parseRDAP(ip string, data []byte, finalHost string) (Info, string, error) {
	var raw rdapResponse
	if err := json.Unmarshal(data, &raw); err != nil {
		return Info{}, "", err
	}

	org := extractRDAPOrg(raw.Entities)
	if org == "" {
		// Fall back to first meaningful remark line (APNIC/RIPE often put org name in remarks).
		for _, r := range raw.Remarks {
			for _, d := range r.Description {
				d = strings.TrimSpace(d)
				if d != "" && !isBoilerplateRemark(d) {
					org = d
					break
				}
			}
			if org != "" {
				break
			}
		}
	}

	cidr := extractRDAPCIDR(raw)
	rir := inferRIR(finalHost, raw.Port43)
	country := strings.ToUpper(strings.TrimSpace(raw.Country))
	netName := strings.TrimSpace(raw.Name)
	handle := strings.TrimSpace(raw.Handle)

	found := org != "" || country != "" || netName != "" || cidr != ""
	return Info{
		IP:      ip,
		Public:  true,
		Found:   found,
		Country: country,
		Org:     org,
		NetName: netName,
		CIDR:    cidr,
		RIR:     rir,
		Handle:  handle,
		Source:  "rdap",
	}, strings.TrimSpace(raw.Port43), nil
}

func extractRDAPCIDR(raw rdapResponse) string {
	for _, c := range raw.CIDRs {
		if c.V4Prefix != "" && c.Length > 0 {
			return fmt.Sprintf("%s/%d", c.V4Prefix, c.Length)
		}
		if c.V6Prefix != "" && c.Length > 0 {
			return fmt.Sprintf("%s/%d", c.V6Prefix, c.Length)
		}
	}
	if raw.StartAddress != "" && raw.EndAddress != "" {
		if cidr := rangeToCIDR(raw.StartAddress, raw.EndAddress); cidr != "" {
			return cidr
		}
		return raw.StartAddress + " - " + raw.EndAddress
	}
	return ""
}

func rangeToCIDR(startStr, endStr string) string {
	start := net.ParseIP(strings.TrimSpace(startStr))
	end := net.ParseIP(strings.TrimSpace(endStr))
	if start == nil || end == nil {
		return ""
	}
	s4, e4 := start.To4(), end.To4()
	if s4 != nil && e4 != nil {
		sv := uint32(s4[0])<<24 | uint32(s4[1])<<16 | uint32(s4[2])<<8 | uint32(s4[3])
		ev := uint32(e4[0])<<24 | uint32(e4[1])<<16 | uint32(e4[2])<<8 | uint32(e4[3])
		if ev < sv {
			return ""
		}
		diff := ev - sv + 1
		if diff > 0 && (diff&(diff-1)) == 0 {
			hostBits := bits.TrailingZeros32(diff)
			if sv&((uint32(1)<<hostBits)-1) == 0 {
				return fmt.Sprintf("%s/%d", s4.String(), 32-hostBits)
			}
		}
	}
	return ""
}

func extractRDAPOrg(entities []rdapEntity) string {
	bestScore := -1
	bestName := ""

	var walk func(list []rdapEntity, depth int)
	walk = func(list []rdapEntity, depth int) {
		if depth > 4 {
			return
		}
		for _, ent := range list {
			fn, kind := parseVCard(ent.VCardArray)
			if fn != "" && !isGenericOrgName(fn) {
				score := rolePriority(ent.Roles)
				if strings.EqualFold(kind, "org") {
					score += 20
				} else if strings.EqualFold(kind, "individual") {
					score -= 10
				}
				score -= depth * 2
				if score > bestScore {
					bestScore = score
					bestName = fn
				}
			}
			if len(ent.Entities) > 0 {
				walk(ent.Entities, depth+1)
			}
		}
	}
	walk(entities, 0)
	return bestName
}

func rolePriority(roles []string) int {
	best := 10
	for _, r := range roles {
		switch strings.ToLower(strings.TrimSpace(r)) {
		case "registrant":
			if 50 > best {
				best = 50
			}
		case "administrative":
			if 35 > best {
				best = 35
			}
		case "technical":
			if 25 > best {
				best = 25
			}
		case "abuse":
			if 15 > best {
				best = 15
			}
		case "noc":
			if 20 > best {
				best = 20
			}
		}
	}
	return best
}

func parseVCard(vcard []any) (fn string, kind string) {
	if len(vcard) < 2 {
		return "", ""
	}
	props, ok := vcard[1].([]any)
	if !ok {
		return "", ""
	}
	for _, item := range props {
		arr, ok := item.([]any)
		if !ok || len(arr) < 4 {
			continue
		}
		name, _ := arr[0].(string)
		val, _ := arr[3].(string)
		val = strings.TrimSpace(val)
		switch strings.ToLower(name) {
		case "fn":
			if val != "" && fn == "" {
				fn = val
			}
		case "org":
			if val != "" && fn == "" {
				fn = val
			}
		case "kind":
			if val != "" {
				kind = val
			}
		}
	}
	return fn, kind
}

func isGenericOrgName(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	switch low {
	case "", "abuse", "noc", "admin", "hostmaster", "network operations",
		"role", "irt", "abuse contact", "ip admin":
		return true
	}
	return strings.HasPrefix(low, "abuse@") || strings.Contains(low, "abuse contact")
}

func isBoilerplateRemark(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "spam") ||
		strings.Contains(low, "abuse") ||
		strings.Contains(low, "http://") ||
		strings.Contains(low, "https://") ||
		strings.Contains(low, "transferred") ||
		strings.Contains(low, "geofeed")
}

func inferRIR(host, port43 string) string {
	combined := strings.ToLower(host + " " + port43)
	switch {
	case strings.Contains(combined, "arin"):
		return "ARIN"
	case strings.Contains(combined, "apnic"):
		return "APNIC"
	case strings.Contains(combined, "ripe"):
		return "RIPE NCC"
	case strings.Contains(combined, "lacnic"):
		return "LACNIC"
	case strings.Contains(combined, "afrinic"):
		return "AFRINIC"
	case strings.Contains(combined, "krnic") || strings.Contains(combined, "kisa"):
		return "KRNIC"
	case strings.Contains(combined, "jpnic") || strings.Contains(combined, "nic.ad.jp"):
		return "JPNIC"
	case strings.Contains(combined, "registro.br"):
		return "LACNIC / NIC.br"
	default:
		return ""
	}
}

// --- TCP 43 WHOIS fallback ---

func (l *Lookup) fetchWhois(ctx context.Context, ip, initialServer string) (Info, error) {
	server := strings.TrimSpace(initialServer)
	if server == "" {
		server = l.ianaWhois
	}

	var best Info
	visited := make(map[string]bool)
	for hop := 0; hop < 3 && server != ""; hop++ {
		low := strings.ToLower(server)
		if visited[low] {
			break
		}
		visited[low] = true

		text, err := l.queryWhoisServer(ctx, server, ip)
		if err != nil {
			if best.Found {
				return best, nil
			}
			return Info{}, err
		}

		parsed, refer := parseWhoisText(ip, text, server)
		if parsed.Found {
			if !best.Found {
				best = parsed
			} else {
				// Prefer more specific downstream registry fields (e.g. KRNIC over APNIC).
				best = mergeInfo(parsed, best)
			}
		}
		if refer == "" || strings.EqualFold(refer, server) {
			break
		}
		server = refer
	}

	if !best.Found {
		return Info{}, errors.New("whois returned no matching fields")
	}
	best.Source = "whois"
	return best, nil
}

func (l *Lookup) queryWhoisServer(ctx context.Context, server, query string) (string, error) {
	host := server
	if !strings.Contains(host, ":") {
		host = net.JoinHostPort(host, "43")
	}
	conn, err := l.whoisDialer(ctx, host)
	if err != nil {
		return "", err
	}
	defer conn.Close()

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline)
	} else {
		_ = conn.SetDeadline(time.Now().Add(l.timeout))
	}

	wireQuery := query
	if strings.Contains(strings.ToLower(server), "arin") {
		wireQuery = "n + " + query
	}
	if _, err := io.WriteString(conn, wireQuery+"\r\n"); err != nil {
		return "", err
	}

	data, err := io.ReadAll(io.LimitReader(conn, maxWhoisBodyBytes))
	if err != nil && len(data) == 0 {
		return "", err
	}
	return string(data), nil
}

func parseWhoisText(ip, text, server string) (Info, string) {
	info := Info{
		IP:     ip,
		Public: true,
		RIR:    inferRIR(server, ""),
	}
	var refer string
	var descrCandidate string
	var inetnum string

	scanner := bufio.NewScanner(strings.NewReader(text))
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" || strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			continue
		}
		idx := strings.IndexByte(line, ':')
		if idx <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:idx]))
		val := strings.TrimSpace(line[idx+1:])
		if val == "" {
			continue
		}

		switch key {
		case "refer", "whois", "referralserver":
			if refer == "" {
				refer = cleanWhoisRefer(val)
			}
		case "orgname", "org-name", "organization", "owner", "기관명":
			if info.Org == "" && !isGenericOrgName(val) {
				info.Org = val
			}
		case "descr":
			if descrCandidate == "" && !isBoilerplateRemark(val) && !isGenericOrgName(val) {
				descrCandidate = val
			}
		case "netname", "네트워크 이름":
			if info.NetName == "" {
				info.NetName = val
			}
		case "country":
			if info.Country == "" && len(val) == 2 {
				info.Country = strings.ToUpper(val)
			}
		case "cidr", "route", "route6":
			if info.CIDR == "" {
				// ARIN sometimes returns comma-separated CIDRs; take the first for concise display.
				first := strings.TrimSpace(strings.Split(val, ",")[0])
				info.CIDR = first
			}
		case "inetnum", "netrange":
			if inetnum == "" {
				inetnum = val
			}
		case "nethandle":
			if info.Handle == "" {
				info.Handle = val
			}
		}
	}

	if info.Org == "" && descrCandidate != "" {
		info.Org = descrCandidate
	}
	if info.CIDR == "" && inetnum != "" {
		parts := strings.Split(inetnum, "-")
		if len(parts) == 2 {
			if cidr := rangeToCIDR(parts[0], parts[1]); cidr != "" {
				info.CIDR = cidr
			} else {
				info.CIDR = strings.TrimSpace(inetnum)
			}
		} else {
			info.CIDR = strings.TrimSpace(inetnum)
		}
	}

	info.Found = info.Org != "" || info.Country != "" || info.NetName != "" || info.CIDR != ""
	return info, refer
}

func cleanWhoisRefer(v string) string {
	v = strings.TrimSpace(v)
	v = strings.TrimPrefix(v, "whois://")
	v = strings.TrimPrefix(v, "rwhois://")
	if idx := strings.IndexByte(v, '/'); idx > 0 {
		v = v[:idx]
	}
	if host, _, err := net.SplitHostPort(v); err == nil {
		return host
	}
	return strings.TrimSpace(v)
}
