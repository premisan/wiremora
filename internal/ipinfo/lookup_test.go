package ipinfo

import (
	"context"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func mockHTTPResponse(req *http.Request, status int, body string) *http.Response {
	return &http.Response{
		StatusCode: status,
		Header:     http.Header{"Content-Type": []string{"application/rdap+json"}},
		Body:       io.NopCloser(strings.NewReader(body)),
		Request:    req,
	}
}

func TestIsPublicIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"8.8.8.8", true},
		{"1.1.1.1", true},
		{"223.130.195.200", true},
		{"2606:4700:4700::1111", true},
		{"10.0.0.1", false},
		{"172.16.5.4", false},
		{"192.168.1.10", false},
		{"127.0.0.1", false},
		{"::1", false},
		{"169.254.1.1", false},
		{"fe80::1", false},
		{"100.64.0.1", false},
		{"224.0.0.251", false},
		{"255.255.255.255", false},
		{"192.0.2.1", false},
		{"2001:db8::1", false},
		{"fc00::1", false},
	}
	for _, tc := range cases {
		got := IsPublicIP(net.ParseIP(tc.ip))
		if got != tc.want {
			t.Errorf("IsPublicIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestLookupPrivateIPSkipsNetwork(t *testing.T) {
	var hits atomic.Int32
	l := New()
	l.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			hits.Add(1)
			return mockHTTPResponse(req, http.StatusOK, `{}`), nil
		}),
	}

	info, err := l.Query(context.Background(), "192.168.1.1")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if info.Public || info.Found {
		t.Fatalf("expected non-public empty info, got %+v", info)
	}
	if hits.Load() != 0 {
		t.Fatalf("expected 0 network calls for private IP, got %d", hits.Load())
	}
}

func TestLookupRDAPAndCaching(t *testing.T) {
	var hits atomic.Int32
	l := New()
	l.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			hits.Add(1)
			return mockHTTPResponse(req, http.StatusOK, `{
				"handle": "NET-1-1-1-0-1",
				"startAddress": "1.1.1.0",
				"endAddress": "1.1.1.255",
				"name": "APNIC-LABS",
				"country": "AU",
				"port43": "whois.apnic.net",
				"cidr0_cidrs": [{"v4prefix": "1.1.1.0", "length": 24}],
				"entities": [
					{
						"roles": ["abuse"],
						"vcardArray": ["vcard", [["fn", {}, "text", "Abuse Contact"]]]
					},
					{
						"roles": ["registrant"],
						"vcardArray": ["vcard", [["fn", {}, "text", "Cloudflare, Inc."], ["kind", {}, "text", "org"]]]
					}
				]
			}`), nil
		}),
	}

	info, err := l.Query(context.Background(), "1.1.1.1")
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if !info.Found || !info.Public {
		t.Fatalf("expected found public info, got %+v", info)
	}
	if info.Country != "AU" || info.Org != "Cloudflare, Inc." || info.NetName != "APNIC-LABS" || info.CIDR != "1.1.1.0/24" || info.RIR != "APNIC" {
		t.Fatalf("unexpected parsed info: %+v", info)
	}
	if info.Cached {
		t.Fatalf("first query should not be cached")
	}

	// Second call must hit cache without making another HTTP call.
	info2, err := l.Query(context.Background(), "1.1.1.1")
	if err != nil {
		t.Fatalf("second Query failed: %v", err)
	}
	if !info2.Cached || info2.Org != "Cloudflare, Inc." {
		t.Fatalf("expected cached hit, got %+v", info2)
	}
	if hits.Load() != 1 {
		t.Fatalf("expected exactly 1 RDAP HTTP request, got %d", hits.Load())
	}
}

func TestLookupInflightDeduplication(t *testing.T) {
	var hits atomic.Int32
	l := New()
	l.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			hits.Add(1)
			time.Sleep(40 * time.Millisecond)
			return mockHTTPResponse(req, http.StatusOK, `{"name":"GOOGLE","country":"US","startAddress":"8.8.8.0","endAddress":"8.8.8.255","entities":[{"roles":["registrant"],"vcardArray":["vcard",[["fn",{},"text","Google LLC"],["kind",{},"text","org"]]]}]}`), nil
		}),
	}

	var wg sync.WaitGroup
	for i := 0; i < 6; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			info, err := l.Query(context.Background(), "8.8.8.8")
			if err != nil || info.Org != "Google LLC" || info.CIDR != "8.8.8.0/24" {
				t.Errorf("unexpected concurrent lookup result: %+v, err=%v", info, err)
			}
		}()
	}
	wg.Wait()

	if hits.Load() != 1 {
		t.Fatalf("expected 1 deduplicated request, got %d", hits.Load())
	}
}

func TestLookupWhoisFallback(t *testing.T) {
	l := New()
	l.httpClient = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			return mockHTTPResponse(req, http.StatusServiceUnavailable, ""), nil
		}),
	}
	l.whoisDialer = func(ctx context.Context, addr string) (net.Conn, error) {
		c1, c2 := net.Pipe()
		go func() {
			defer c2.Close()
			buf := make([]byte, 256)
			_, _ = c2.Read(buf)
			if addr == "whois.iana.org:43" {
				_, _ = c2.Write([]byte("refer: whois.krnic.net\r\n"))
				return
			}
			_, _ = c2.Write([]byte(
				"inetnum: 223.130.195.0 - 223.130.195.255\r\n" +
					"netname: NAVER-NET\r\n" +
					"country: KR\r\n" +
					"OrgName: NAVER Corp.\r\n",
			))
		}()
		return c1, nil
	}

	info, err := l.Query(context.Background(), "223.130.195.200")
	if err != nil {
		t.Fatalf("Query failed: %v", err)
	}
	if !info.Found || info.Country != "KR" || info.Org != "NAVER Corp." || info.NetName != "NAVER-NET" || info.CIDR != "223.130.195.0/24" || info.RIR != "KRNIC" || info.Source != "whois" {
		t.Fatalf("unexpected whois fallback info: %+v", info)
	}
}
