package domainage

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"scalemail/internal/core"
)

var testNow = time.Date(2026, 12, 7, 12, 0, 0, 0, time.UTC)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

// rdapServer answers domain queries from a table of ages in days; -1 means
// 404. It counts requests per domain.
type rdapServer struct {
	*httptest.Server
	mu    sync.Mutex
	ages  map[string]int
	calls map[string]int
	delay time.Duration
	hook  func(w http.ResponseWriter, r *http.Request) bool // true: handled
}

func newRDAPServer(t *testing.T, ages map[string]int) *rdapServer {
	s := &rdapServer{ages: ages, calls: map[string]int{}}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/domain/")
		s.mu.Lock()
		s.calls[name]++
		hook, delay := s.hook, s.delay
		age, ok := s.ages[name]
		s.mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		if hook != nil && hook(w, r) {
			return
		}
		if !ok || age < 0 {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/rdap+json")
		fmt.Fprintf(w, `{"objectClassName":"domain","ldhName":%q,"events":[{"eventAction":"last changed","eventDate":"2026-01-01T00:00:00Z"},{"eventAction":"registration","eventDate":%q}]}`,
			strings.ToUpper(name), testNow.Add(-time.Duration(age)*24*time.Hour-time.Hour).Format(time.RFC3339))
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *rdapServer) count(name string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.calls[name]
}

func (s *rdapServer) total() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := 0
	for _, c := range s.calls {
		n += c
	}
	return n
}

func newTestPlugin(t *testing.T, srv string, mod func(*Settings)) *Plugin {
	t.Helper()
	s := DefaultSettings()
	s.CacheFile, s.BootstrapFile, s.BootstrapURL = "", "", ""
	s.Servers = map[string]string{"test": srv, "example": srv}
	if mod != nil {
		mod(&s)
	}
	p, err := New(s, quiet())
	if err != nil {
		t.Fatal(err)
	}
	p.now = func() time.Time { return testNow }
	p.rdap.now = p.now
	t.Cleanup(func() { p.Close() })
	return p
}

// msg builds a message from "location=domain" pairs; "url:<loc>=<url>"
// adds a URL artifact.
func msg(pairs ...string) *core.Message {
	m := &core.Message{}
	for i, pr := range pairs {
		loc, v, _ := strings.Cut(pr, "=")
		id := fmt.Sprintf("a%d", i+1)
		if l, ok := strings.CutPrefix(loc, "url:"); ok {
			m.Artifacts = append(m.Artifacts, core.Artifact{ID: id, Type: core.ArtifactURL, Value: v, Location: l})
			continue
		}
		m.Artifacts = append(m.Artifacts, core.Artifact{ID: id, Type: core.ArtifactDomain, Value: v, Location: loc})
	}
	return m
}

func findingOf(d core.Delta, rule string) (core.Finding, bool) {
	for _, f := range d.Findings {
		if f.RuleID == rule {
			return f, true
		}
	}
	return core.Finding{}, false
}

func TestParseBootstrap(t *testing.T) {
	doc := `{"version":"1.0","services":[
		[["com","NET"],["http://rdap.example/com/","https://rdap.example/com/v1"]],
		[["org"],["https://rdap.example/org/"]],
		[["bad"],["ftp://x/"]],
		[["broken"]],
		[[".kg."],["http://rdap.cctld.example/"]]]}`
	m, err := parseBootstrap(strings.NewReader(doc))
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]string{
		"com": "https://rdap.example/com/v1/", "net": "https://rdap.example/com/v1/",
		"org": "https://rdap.example/org/", "kg": "http://rdap.cctld.example/",
	}
	if len(m) != len(want) {
		t.Fatalf("got %v", m)
	}
	for k, v := range want {
		if m[k] != v {
			t.Errorf("%s: got %q, want %q", k, m[k], v)
		}
	}
	for _, bad := range []string{``, `{`, `{"services":[]}`, `{"services":"x"}`, `[]`} {
		if _, err := parseBootstrap(strings.NewReader(bad)); err == nil {
			t.Errorf("%q: no error", bad)
		}
	}
}

func TestBootstrapDownloadAndFile(t *testing.T) {
	rd := newRDAPServer(t, map[string]int{"fresh.zz": 2})
	var hits atomic.Int32
	boot := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		fmt.Fprintf(w, `{"services":[[["zz"],[%q]]]}`, rd.URL+"/")
	}))
	defer boot.Close()
	dir := t.TempDir()
	p := newTestPlugin(t, rd.URL, func(s *Settings) {
		s.Servers = nil
		s.BootstrapURL = boot.URL
		s.BootstrapFile = filepath.Join(dir, "dns.json")
	})
	if err := p.rdap.refreshBootstrap(context.Background()); err != nil {
		t.Fatal(err)
	}
	d, _ := p.Process(context.Background(), msg("header.From=a.fresh.zz"))
	if _, ok := findingOf(d, RuleSender); !ok {
		t.Fatalf("no finding through the bootstrap server: %+v", d)
	}
	// A second plugin reads the file and needs no download.
	p2 := newTestPlugin(t, rd.URL, func(s *Settings) {
		s.Servers = nil
		s.BootstrapFile = filepath.Join(dir, "dns.json")
	})
	if base, ok := p2.rdap.serverFor("fresh.zz"); !ok || base != rd.URL+"/" {
		t.Fatalf("bootstrap file not loaded: %q %v", base, ok)
	}
	if hits.Load() != 1 {
		t.Fatalf("bootstrap downloaded %d times", hits.Load())
	}
}

func TestParseDate(t *testing.T) {
	cases := []struct {
		in   string
		want string // RFC 3339 UTC, or "" for refused
	}{
		{"2026-12-01T10:00:00Z", "2026-12-01T10:00:00Z"},
		{"2026-12-01T10:00:00.123Z", "2026-12-01T10:00:00.123Z"},
		{"2026-12-01T12:00:00+02:00", "2026-12-01T10:00:00Z"},
		{"2026-12-01T10:00:00+0000", "2026-12-01T10:00:00Z"},
		{"2026-12-01T10:00:00", "2026-12-01T10:00:00Z"},
		{"2026-12-01 10:00:00", "2026-12-01T10:00:00Z"},
		{"2026-12-01", "2026-12-01T00:00:00Z"},
		{" 1997-09-15T04:00:00Z ", "1997-09-15T04:00:00Z"},
		{"1984-12-31T00:00:00Z", ""}, // before the first registration
		{"2027-06-01T00:00:00Z", ""}, // future
		{"yesterday", ""},
		{"", ""},
		{strings.Repeat("9", 100), ""},
	}
	for _, c := range cases {
		got, ok := parseDate(c.in, testNow)
		if c.want == "" {
			if ok {
				t.Errorf("%q: accepted as %v", c.in, got)
			}
			continue
		}
		if !ok || got.Format(time.RFC3339Nano) != c.want {
			t.Errorf("%q: got %v %v, want %s", c.in, got, ok, c.want)
		}
	}
}

func TestParseDomain(t *testing.T) {
	ok := `{"objectClassName":"domain","ldhName":"EVIL.TEST.","events":[
		{"eventAction":"registration","eventDate":"2020-01-01T00:00:00Z"},
		{"eventAction":"registration","eventDate":"2026-12-01T00:00:00Z"},
		{"eventAction":"expiration","eventDate":"2027-12-01T00:00:00Z"}]}`
	reg, err := parseDomain([]byte(ok), "evil.test", testNow)
	if err != nil || !reg.Equal(time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)) {
		t.Fatalf("got %v %v; want the latest registration", reg, err)
	}
	bad := map[string]string{
		"malformed":   `{"events":[`,
		"not domain":  `{"objectClassName":"entity","events":[]}`,
		"other name":  `{"objectClassName":"domain","ldhName":"other.test","events":[{"eventAction":"registration","eventDate":"2026-12-01T00:00:00Z"}]}`,
		"no date":     `{"objectClassName":"domain","events":[{"eventAction":"last changed","eventDate":"2026-12-01T00:00:00Z"}]}`,
		"bad date":    `{"events":[{"eventAction":"registration","eventDate":"soon"}]}`,
		"wrong types": `{"events":"registration"}`,
	}
	for name, doc := range bad {
		if _, err := parseDomain([]byte(doc), "evil.test", testNow); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
}

func TestThresholdsAndBoundaries(t *testing.T) {
	rd := newRDAPServer(t, map[string]int{
		"d0.test": 0, "d6.test": 6, "d7.test": 7, "d29.test": 29, "d30.test": 30,
		"d89.test": 89, "d90.test": 90, "old.test": 3000,
	})
	p := newTestPlugin(t, rd.URL, nil)
	cases := []struct {
		domain string
		score  int
		sev    core.Severity
		fire   bool
	}{
		{"d0.test", 5, core.SeverityWarning, true},
		{"d6.test", 5, core.SeverityWarning, true},
		{"d7.test", 3, core.SeverityWarning, true},
		{"d29.test", 3, core.SeverityWarning, true},
		{"d30.test", 0, core.SeverityInfo, true},
		{"d89.test", 0, core.SeverityInfo, true},
		{"d90.test", 0, 0, false},
		{"old.test", 0, 0, false},
	}
	for _, c := range cases {
		d, err := p.Process(context.Background(), msg("header.From="+c.domain))
		if err != nil {
			t.Fatal(err)
		}
		f, ok := findingOf(d, RuleSender)
		if ok != c.fire {
			t.Errorf("%s: fired=%v, want %v (%+v)", c.domain, ok, c.fire, d.Findings)
			continue
		}
		if ok && (f.Score != c.score || f.Severity != c.sev || f.EffectiveScore() != c.score) {
			t.Errorf("%s: score %d sev %v", c.domain, f.Score, f.Severity)
		}
		if d.Annotations["domain.newest"] != c.domain {
			t.Errorf("%s: newest %q", c.domain, d.Annotations["domain.newest"])
		}
	}
}

func TestSettingsValidation(t *testing.T) {
	for name, mod := range map[string]func(*Settings){
		"score too high": func(s *Settings) { s.Thresholds = []Threshold{{Days: 7, Score: 10}} },
		"negative":       func(s *Settings) { s.Thresholds = []Threshold{{Days: 7, Score: -1}} },
		"no thresholds":  func(s *Settings) { s.Thresholds = nil },
		"zero days":      func(s *Settings) { s.Thresholds = []Threshold{{Days: 0, Score: 1}} },
		"bad server":     func(s *Settings) { s.Servers = map[string]string{"test": "ftp://x"} },
		"zero budget":    func(s *Settings) { s.Budget = 0 },
	} {
		s := DefaultSettings()
		mod(&s)
		if _, err := New(s, quiet()); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSenderLinkFindingsAndAttrs(t *testing.T) {
	rd := newRDAPServer(t, map[string]int{"evil.test": 3, "c0rp.test": 20, "new-link.test": 1, "partner.test": 3000})
	p := newTestPlugin(t, rd.URL, nil)
	m := msg(
		"header.From=evil.test",                  // a1
		"envelope.from=mail.evil.test",           // a2
		"body.html=login.evil.test",              // a3, same domain as the sender: no link finding
		"body.plain=www.c0rp.test",               // a4
		"url:body.plain=https://www.c0rp.test/x", // a5
		"qr:img.png=cdn.new-link.test",           // a6
		"body.plain=www.partner.test",            // a7
		"body.plain=192.0.2.7",                   // a8, IP: ignored
	)
	d, err := p.Process(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	s, ok := findingOf(d, RuleSender)
	if !ok || s.Score != 5 || !strings.Contains(s.Evidence, "evil.test registered 2026-12-04") ||
		!strings.Contains(s.Evidence, "header.From") || !strings.Contains(s.Evidence, "body.html") {
		t.Fatalf("sender finding: %+v", s)
	}
	l, ok := findingOf(d, RuleLink)
	if !ok || l.Score != 5 || !strings.HasPrefix(l.Evidence, "new-link.test") || !strings.Contains(l.Evidence, "c0rp.test") {
		t.Fatalf("link finding (youngest first, all named): %+v", l)
	}
	if !contains(l.ArtifactIDs, "a5") || !contains(l.ArtifactIDs, "a6") || contains(l.ArtifactIDs, "a3") {
		t.Errorf("link artifact ids %v", l.ArtifactIDs)
	}
	if d.Annotations["domain.age.min_days"] != "1" || d.Annotations["domain.newest"] != "new-link.test" {
		t.Errorf("annotations %v", d.Annotations)
	}
	attrs := map[string]map[string]string{}
	for _, a := range d.Artifacts {
		attrs[a.ID] = a.Attrs
	}
	if attrs["a1"]["age_days"] != "3" || attrs["a1"]["registered"] != "2026-12-04" || attrs["a7"]["age_days"] != "3000" {
		t.Errorf("replaced artifacts %v", attrs)
	}
	if m.Artifacts[0].Attrs != nil {
		t.Errorf("the message was modified")
	}
	if rd.count("192.0.2.7") != 0 {
		t.Errorf("an IP was looked up")
	}
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}

func TestUnknownGivesNoFinding(t *testing.T) {
	rd := newRDAPServer(t, map[string]int{})
	p := newTestPlugin(t, rd.URL, nil)
	d, _ := p.Process(context.Background(), msg("header.From=nobody.test", "header.From=nowhere.zz"))
	if len(d.Findings) != 0 || len(d.Annotations) != 0 {
		t.Fatalf("unknown domains gave %+v", d)
	}
	if d.Metrics["unknown"] != 1 || d.Metrics["no_server"] != 1 || d.Metrics["skipped"] != 0 {
		t.Errorf("metrics %v", d.Metrics)
	}
}

func TestSkip(t *testing.T) {
	rd := newRDAPServer(t, nil)
	p := newTestPlugin(t, rd.URL, func(s *Settings) {
		s.Servers = map[string]string{"example": rd.URL}
		s.SkipDomains = []string{"Mailer.Example.", "big.zz"}
	})
	org := &core.OrgContext{
		Domains:  []string{"corp.example"},
		Services: []core.OrgService{{Name: "Login", Domains: []string{"login.idp.example"}}},
		Partners: []core.OrgPartner{{Name: "P", Domains: []string{"partner.example"}}},
	}
	cases := map[string]bool{
		"corp.example":    true, // own
		"idp.example":     true, // a service listed by a subdomain
		"partner.example": true, // partner
		"mailer.example":  true, // skip_domains, case and dot folded
		"big.zz":          true,
		"sub.big.zz":      true,
		"other.example":   false, // .example has a server override
		"evil.test":       true,  // reserved, no override in this plugin
		"x.localhost":     true,
		"x.onion":         true,
		"unrelated.zz":    false,
		"corp-example.zz": false,
	}
	for d, want := range cases {
		if got := p.skip(org, d); got != want {
			t.Errorf("skip(%s) = %v, want %v", d, got, want)
		}
	}
	if p.skip(nil, "unrelated.zz") {
		t.Error("nil context must work")
	}
}

func TestCacheHitsAndSingleflight(t *testing.T) {
	rd := newRDAPServer(t, map[string]int{"evil.test": 3})
	rd.delay = 100 * time.Millisecond
	p := newTestPlugin(t, rd.URL, nil)
	var wg sync.WaitGroup
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			d, _ := p.Process(context.Background(), msg("header.From=evil.test"))
			if _, ok := findingOf(d, RuleSender); !ok {
				t.Error("no finding")
			}
		}()
	}
	wg.Wait()
	if n := rd.count("evil.test"); n != 1 {
		t.Fatalf("%d requests for one domain", n)
	}
	d, _ := p.Process(context.Background(), msg("header.From=evil.test"))
	if d.Metrics["cache_hits"] != 1 || d.Metrics["lookups"] != 0 {
		t.Fatalf("metrics %v", d.Metrics)
	}
}

func TestCacheTTLAndFile(t *testing.T) {
	rd := newRDAPServer(t, map[string]int{"evil.test": 3})
	file := filepath.Join(t.TempDir(), "cache.json")
	p := newTestPlugin(t, rd.URL, func(s *Settings) { s.CacheFile = file })
	p.Process(context.Background(), msg("header.From=evil.test", "header.Reply-To=gone.test"))
	if rd.count("gone.test") != 1 {
		t.Fatal("negative lookup not made")
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
	// A new plugin starts from the file.
	p2 := newTestPlugin(t, rd.URL, func(s *Settings) { s.CacheFile = file })
	d, _ := p2.Process(context.Background(), msg("header.From=evil.test", "header.Reply-To=gone.test"))
	if d.Metrics["cache_hits"] != 2 || rd.total() != 2 {
		t.Fatalf("file cache not used: %v, %d requests", d.Metrics, rd.total())
	}
	// The negative entry expires after negative_ttl, the positive one not.
	p2.now = func() time.Time { return testNow.Add(7 * time.Hour) }
	p2.Process(context.Background(), msg("header.From=evil.test", "header.Reply-To=gone.test"))
	if rd.count("gone.test") != 2 || rd.count("evil.test") != 1 {
		t.Fatalf("TTLs: gone %d, evil %d", rd.count("gone.test"), rd.count("evil.test"))
	}
	// A damaged file is ignored.
	os.WriteFile(file, []byte("{not json"), 0o600)
	newTestPlugin(t, rd.URL, func(s *Settings) { s.CacheFile = file })
}

func TestCacheLRU(t *testing.T) {
	c := newCache(2)
	for _, d := range []string{"a", "b"} {
		c.put(entry{Domain: d, Expires: testNow.Add(time.Hour)})
	}
	c.get("a", testNow) // a is now the most recent
	c.put(entry{Domain: "c", Expires: testNow.Add(time.Hour)})
	if _, ok := c.get("b", testNow); ok {
		t.Error("b should be evicted")
	}
	if _, ok := c.get("a", testNow); !ok {
		t.Error("a evicted")
	}
	if _, ok := c.get("a", testNow.Add(2*time.Hour)); ok {
		t.Error("expired entry returned")
	}
}

func TestRateLimitBackoff(t *testing.T) {
	rd := newRDAPServer(t, map[string]int{"a.test": 3, "b.test": 3})
	var limited atomic.Bool
	limited.Store(true)
	rd.hook = func(w http.ResponseWriter, r *http.Request) bool {
		if limited.Load() {
			w.Header().Set("Retry-After", "120")
			w.WriteHeader(http.StatusTooManyRequests)
			return true
		}
		return false
	}
	p := newTestPlugin(t, rd.URL, nil)
	d, _ := p.Process(context.Background(), msg("header.From=a.test"))
	if len(d.Findings) != 0 {
		t.Fatal("finding while rate limited")
	}
	limited.Store(false)
	// The server is cooling down: no request, and the 429 was not cached.
	p.Process(context.Background(), msg("header.From=a.test", "body.plain=b.test"))
	if rd.total() != 1 {
		t.Fatalf("%d requests during the cool-down", rd.total())
	}
	p.now = func() time.Time { return testNow.Add(121 * time.Second) }
	p.rdap.now = p.now
	d, _ = p.Process(context.Background(), msg("header.From=a.test"))
	if _, ok := findingOf(d, RuleSender); !ok {
		t.Fatalf("no finding after the cool-down: %+v", d)
	}
	if got := parseRetryAfter("Mon, 07 Dec 2026 12:01:00 GMT", testNow); got != time.Minute {
		t.Errorf("HTTP date Retry-After: %v", got)
	}
	if parseRetryAfter("soon", testNow) != 0 {
		t.Error("bad Retry-After accepted")
	}
}

func TestLookupCap(t *testing.T) {
	ages := map[string]int{}
	pairs := []string{"body.plain=d9.test"} // a link first ...
	for i := 0; i < 9; i++ {
		ages[fmt.Sprintf("d%d.test", i)] = 3
	}
	for i := 0; i < 8; i++ {
		pairs = append(pairs, fmt.Sprintf("body.plain=d%d.test", i))
	}
	pairs = append(pairs, "header.From=d8.test") // ... the sender last
	rd := newRDAPServer(t, ages)
	p := newTestPlugin(t, rd.URL, func(s *Settings) { s.MaxLookups = 3 })
	d, _ := p.Process(context.Background(), msg(pairs...))
	if rd.total() != 3 || d.Metrics["lookups"] != 3 || d.Metrics["capped"] != 7 {
		t.Fatalf("%d requests, metrics %v", rd.total(), d.Metrics)
	}
	if rd.count("d8.test") != 1 || rd.count("d9.test") != 1 || rd.count("d0.test") != 1 {
		t.Errorf("sender first, then links in order: %v", rd.calls)
	}
}

func TestTimeoutsAndBudget(t *testing.T) {
	rd := newRDAPServer(t, map[string]int{"slow.test": 3})
	rd.delay = 2 * time.Second
	p := newTestPlugin(t, rd.URL, func(s *Settings) {
		s.Budget = 150 * time.Millisecond
		s.LookupTimeout = 300 * time.Millisecond
	})
	p.now = time.Now
	start := time.Now()
	d, err := p.Process(context.Background(), msg("header.From=slow.test"))
	if err != nil {
		t.Fatal(err)
	}
	if el := time.Since(start); el > time.Second {
		t.Fatalf("Process took %v with a 150ms budget", el)
	}
	if len(d.Findings) != 0 {
		t.Fatal("finding from a timed-out lookup")
	}
	// The caller's context ends first.
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start = time.Now()
	p.Process(ctx, msg("header.From=other-slow.test"))
	if el := time.Since(start); el > time.Second {
		t.Fatalf("Process ignored its context: %v", el)
	}
}

func TestBadAnswers(t *testing.T) {
	rd := newRDAPServer(t, nil)
	rd.hook = func(w http.ResponseWriter, r *http.Request) bool {
		switch {
		case strings.Contains(r.URL.Path, "malformed"):
			io.WriteString(w, `{"objectClassName":"domain","events":[{"eventAction":"registration"`)
		case strings.Contains(r.URL.Path, "huge"):
			io.WriteString(w, `{"objectClassName":"domain","remarks":"`+strings.Repeat("x", 300<<10)+`"}`)
		case strings.Contains(r.URL.Path, "loop"):
			http.Redirect(w, r, r.URL.Path, http.StatusFound)
		case strings.Contains(r.URL.Path, "error"):
			http.Error(w, "no", http.StatusInternalServerError)
		default:
			return false
		}
		return true
	}
	p := newTestPlugin(t, rd.URL, nil)
	for _, dom := range []string{"malformed.test", "huge.test", "loop.test", "error.test"} {
		reg, err := p.rdap.lookup(context.Background(), dom)
		if err == nil {
			t.Errorf("%s: no error (%v)", dom, reg)
		}
		d, _ := p.Process(context.Background(), msg("header.From="+dom))
		if len(d.Findings) != 0 {
			t.Errorf("%s: finding %+v", dom, d.Findings)
		}
	}
	if n := rd.count("loop.test"); n > 2*(maxRedirects+1) {
		t.Errorf("redirects not limited: %d requests", n)
	}
	if _, err := p.rdap.lookup(context.Background(), "huge.test"); err != errTooLarge {
		t.Errorf("huge: %v", err)
	}
}

func FuzzParseDomain(f *testing.F) {
	f.Add([]byte(`{"objectClassName":"domain","ldhName":"evil.test","events":[{"eventAction":"registration","eventDate":"2026-12-01T00:00:00Z"}]}`))
	f.Add([]byte(`{"events":[{"eventAction":"registration","eventDate":"2026-12-01"}]}`))
	f.Add([]byte(`[]`))
	f.Fuzz(func(t *testing.T, data []byte) {
		reg, err := parseDomain(data, "evil.test", testNow)
		if err == nil && (reg.Before(earliestRegistration) || reg.After(testNow.Add(24*time.Hour))) {
			t.Fatalf("date out of range accepted: %v", reg)
		}
	})
}

func FuzzParseBootstrap(f *testing.F) {
	f.Add(`{"services":[[["com"],["https://rdap.example/"]]]}`)
	f.Add(`{"services":[[[],[]],[["a"]]]}`)
	f.Fuzz(func(t *testing.T, doc string) {
		m, err := parseBootstrap(strings.NewReader(doc))
		if err != nil {
			return
		}
		for tld, base := range m {
			if tld == "" || !strings.HasSuffix(base, "/") || !strings.HasPrefix(base, "http") {
				t.Fatalf("bad entry %q -> %q", tld, base)
			}
		}
	})
}
