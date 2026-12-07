package pagecheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// fakeResolver answers from a table; a name with several entries in seq
// gets them one per lookup (DNS rebinding).
type fakeResolver struct {
	mu    sync.Mutex
	seq   map[string][][]string
	calls map[string]int
}

func newResolver(m map[string][]string) *fakeResolver {
	r := &fakeResolver{seq: map[string][][]string{}, calls: map[string]int{}}
	for k, v := range m {
		r.seq[k] = [][]string{v}
	}
	return r
}

func (r *fakeResolver) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	s, ok := r.seq[strings.ToLower(host)]
	if !ok {
		return nil, fmt.Errorf("no such host %s", host)
	}
	n := r.calls[host]
	r.calls[host]++
	answer := s[min(n, len(s)-1)]
	var out []net.IPAddr
	for _, a := range answer {
		out = append(out, net.IPAddr{IP: net.ParseIP(a)})
	}
	return out, nil
}

func portOf(t *testing.T, srv *httptest.Server) int {
	u, _ := url.Parse(srv.URL)
	p, err := strconv.Atoi(u.Port())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// labFetcher may reach 127.0.0.1 on the test server's port only, the way
// allow_private_cidrs opens the lab network.
func labFetcher(t *testing.T, srv *httptest.Server, r Resolver, mod func(*Config)) *Fetcher {
	t.Helper()
	c := DefaultConfig()
	c.AllowPrivateCIDRs = []string{"127.0.0.1/32"}
	c.AllowedPorts = []int{portOf(t, srv)}
	if mod != nil {
		mod(&c)
	}
	f, err := newFetcher(c, r)
	if err != nil {
		t.Fatal(err)
	}
	return f
}

func TestGuardAddresses(t *testing.T) {
	g, _ := newGuard(nil, []int{80})
	blocked := []string{
		"127.0.0.1", "127.8.9.10", "10.0.0.1", "172.16.5.4", "192.168.1.1", "169.254.169.254",
		"100.64.0.1", "100.127.255.254", "0.0.0.0", "0.1.2.3", "224.0.0.1", "239.1.1.1", "255.255.255.255",
		"192.0.2.1", "198.51.100.7", "203.0.113.9", "198.18.0.1", "240.0.0.1", "192.0.0.8",
		"::", "::1", "fe80::1", "fc00::1", "fd12:3456::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1",
		"::ffff:169.254.169.254", "64:ff9b::a00:1", "2002:7f00:1::1", "2001:db8::1", "2001::1", "fec0::1",
		"fd00:ec2::254", "::127.0.0.1",
	}
	for _, s := range blocked {
		if err := g.checkIP(netip.MustParseAddr(s)); !errors.Is(err, ErrBlockedAddress) {
			t.Errorf("%s: allowed", s)
		}
	}
	// A public unicast address (never connected to here).
	if err := g.checkIP(netip.MustParseAddr("8.8.8.8")); err != nil {
		t.Errorf("public address refused: %v", err)
	}
	// allow_private_cidrs opens private ranges but never link-local or metadata.
	lab, _ := newGuard([]string{"10.77.0.0/24", "169.254.0.0/16", "fd00::/8"}, []int{80})
	if lab.checkIP(netip.MustParseAddr("10.77.0.66")) != nil {
		t.Error("lab address refused")
	}
	if lab.checkIP(netip.MustParseAddr("10.78.0.1")) == nil {
		t.Error("address outside the lab range allowed")
	}
	for _, s := range []string{"169.254.169.254", "fd00:ec2::254", "fe80::1"} {
		if lab.checkIP(netip.MustParseAddr(s)) == nil {
			t.Errorf("%s allowed through allow_private_cidrs", s)
		}
	}
	// The socket hook sees numeric addresses.
	if g.control("tcp4", "127.0.0.1:80", nil) == nil || g.control("tcp6", "[::1]:80", nil) == nil ||
		g.control("tcp4", "8.8.8.8:8080", nil) == nil || g.control("tcp4", "bogus", nil) == nil {
		t.Error("control hook let a blocked address or port through")
	}
	if g.control("tcp4", "8.8.8.8:80", nil) != nil {
		t.Error("control hook refused a public address")
	}
}

func TestFetchRefusesPrivateTargets(t *testing.T) {
	var hits int
	var mu sync.Mutex
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		switch r.URL.Path {
		case "/to-metadata":
			http.Redirect(w, r, "http://169.254.169.254/latest/meta-data/", http.StatusFound)
		case "/to-internal":
			http.Redirect(w, r, "http://intranet.test:"+r.URL.Query().Get("p")+"/", http.StatusFound)
		case "/to-rebind":
			http.Redirect(w, r, "http://rebind.test:"+r.URL.Query().Get("p")+"/second", http.StatusFound)
		default:
			io.WriteString(w, "<html><body>ok page</body></html>")
		}
	}))
	defer srv.Close()
	p := strconv.Itoa(portOf(t, srv))
	res := newResolver(map[string][]string{
		"private.test":  {"10.0.0.5"},
		"intranet.test": {"192.168.10.10"},
		"mixed.test":    {"127.0.0.1", "10.0.0.1"},
		"page.test":     {"127.0.0.1"},
	})
	res.seq["rebind.test"] = [][]string{{"127.0.0.1"}, {"10.0.0.1"}}

	// No allow list: the test server on loopback is refused as a literal.
	strict, _ := newFetcher(func() Config { c := DefaultConfig(); c.AllowedPorts = []int{portOf(t, srv)}; return c }(), res)
	if r := strict.fetch(context.Background(), srv.URL+"/", 1<<20, pageTypes); !errors.Is(r.Err, ErrBlockedAddress) {
		t.Errorf("literal loopback: %v", r.Err)
	}
	if r := strict.fetch(context.Background(), "http://private.test:"+p+"/", 1<<20, pageTypes); !errors.Is(r.Err, ErrBlockedAddress) {
		t.Errorf("name resolving to a private address: %v", r.Err)
	}

	f := labFetcher(t, srv, res, func(c *Config) { c.AllowedPorts = append(c.AllowedPorts, 80) })
	cases := map[string]string{
		"redirect to metadata":           srv.URL + "/to-metadata",
		"redirect to a private name":     srv.URL + "/to-internal?p=" + p,
		"rebinding on the second lookup": "http://rebind.test:" + p + "/to-rebind?p=" + p,
		"one private answer among many":  "http://mixed.test:" + p + "/",
	}
	for name, u := range cases {
		r := f.fetch(context.Background(), u, 1<<20, pageTypes)
		if !errors.Is(r.Err, ErrBlockedAddress) || r.OK() {
			t.Errorf("%s: err %v, status %d", name, r.Err, r.Status)
		}
	}
	if res.calls["rebind.test"] != 2 {
		t.Errorf("rebind.test resolved %d times; the second answer must be checked", res.calls["rebind.test"])
	}
	// The allowed case works, through the name.
	if r := f.fetch(context.Background(), "http://page.test:"+p+"/", 1<<20, pageTypes); !r.OK() || !strings.Contains(string(r.Body), "ok page") {
		t.Fatalf("allowed fetch failed: %+v", r)
	}
}

func TestFetchSchemesAndPorts(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/to-file" {
			http.Redirect(w, r, "file:///etc/passwd", http.StatusFound)
			return
		}
		io.WriteString(w, "x")
	}))
	defer srv.Close()
	f := labFetcher(t, srv, nil, nil)
	for _, u := range []string{"ftp://127.0.0.1/", "javascript:alert(1)", "file:///etc/passwd", srv.URL + "/to-file"} {
		if r := f.fetch(context.Background(), u, 1<<20, pageTypes); !errors.Is(r.Err, errScheme) {
			t.Errorf("%s: %v", u, r.Err)
		}
	}
	other := labFetcher(t, srv, nil, func(c *Config) { c.AllowedPorts = []int{80, 443} })
	if r := other.fetch(context.Background(), srv.URL+"/", 1<<20, pageTypes); !errors.Is(r.Err, errBlockedPort) {
		t.Errorf("port outside the list: %v", r.Err)
	}
}

func TestFetchCaps(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/big":
			w.Header().Set("Content-Type", "text/html")
			io.WriteString(w, "<html><body>"+strings.Repeat("A", 3<<20))
		case "/slow":
			w.Header().Set("Content-Type", "text/html")
			w.(http.Flusher).Flush()
			select {
			case <-time.After(3 * time.Second):
			case <-r.Context().Done():
			}
		case "/loop":
			http.Redirect(w, r, "/loop", http.StatusFound)
		case "/image":
			w.Header().Set("Content-Type", "image/png")
			w.Write([]byte("\x89PNG\r\n\x1a\n"))
		case "/sniff":
			w.Header()["Content-Type"] = nil
			io.WriteString(w, "<!DOCTYPE html><html><title>t</title></html>")
		}
	}))
	defer srv.Close()
	f := labFetcher(t, srv, nil, nil)
	r := f.fetch(context.Background(), srv.URL+"/big", 1<<20, pageTypes)
	if !r.OK() || !r.Truncated || len(r.Body) != 1<<20 {
		t.Errorf("size cap: ok %v truncated %v len %d", r.OK(), r.Truncated, len(r.Body))
	}
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	r = f.fetch(ctx, srv.URL+"/slow", 1<<20, pageTypes)
	if r.Err == nil || time.Since(start) > 2*time.Second {
		t.Errorf("time cap: err %v after %v", r.Err, time.Since(start))
	}
	r = f.fetch(context.Background(), srv.URL+"/loop", 1<<20, pageTypes)
	if !errors.Is(r.Err, errTooManyHops) || len(r.Chain) != 6 {
		t.Errorf("redirect limit: %v, %d hops", r.Err, len(r.Chain))
	}
	r = f.fetch(context.Background(), srv.URL+"/image", 1<<20, pageTypes)
	if !errors.Is(r.Err, errContentType) || r.Body != nil {
		t.Errorf("content type: %v", r.Err)
	}
	r = f.fetch(context.Background(), srv.URL+"/sniff", 1<<20, pageTypes)
	if !r.OK() || r.ContentType != "text/html" {
		t.Errorf("sniffed type: %+v", r)
	}
}

func TestFetchSendsNothingExtra(t *testing.T) {
	var mu sync.Mutex
	var seen []http.Header
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Header.Clone())
		mu.Unlock()
		if r.URL.Path == "/first" {
			http.SetCookie(w, &http.Cookie{Name: "track", Value: "1", Path: "/"})
			http.Redirect(w, r, "/second", http.StatusFound)
			return
		}
		if r.Method != http.MethodGet {
			t.Errorf("method %s", r.Method)
		}
		io.WriteString(w, "<p>done</p>")
	}))
	defer srv.Close()
	// A proxy in the environment must not be used.
	t.Setenv("HTTP_PROXY", "http://127.0.0.1:1")
	t.Setenv("http_proxy", "http://127.0.0.1:1")
	f := labFetcher(t, srv, nil, nil)
	u := strings.Replace(srv.URL, "http://", "http://alice:secret@", 1) + "/first"
	r := f.fetch(context.Background(), u, 1<<20, pageTypes)
	if !r.OK() {
		t.Fatalf("fetch: %+v", r)
	}
	if len(seen) != 2 {
		t.Fatalf("%d requests", len(seen))
	}
	for _, h := range seen {
		if h.Get("Cookie") != "" || h.Get("Authorization") != "" || h.Get("Referer") != "" {
			t.Errorf("sent cookie, credentials or referer: %v", h)
		}
		if h.Get("User-Agent") == "" || strings.Contains(strings.ToLower(h.Get("User-Agent")), "scalemail") {
			t.Errorf("user agent %q", h.Get("User-Agent"))
		}
	}
	if strings.Contains(r.Chain[0], "secret") {
		t.Error("the user part was kept")
	}
}
