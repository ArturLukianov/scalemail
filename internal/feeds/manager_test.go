package feeds

import (
	"archive/zip"
	"bytes"
	"context"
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
)

var quiet = slog.New(slog.NewTextHandler(io.Discard, nil))

// feedServer serves a body that the test can change, with an ETag.
type feedServer struct {
	*httptest.Server
	mu       sync.Mutex
	body     []byte
	status   int
	etag     string
	requests atomic.Int32
	lastReq  http.Header
	delay    time.Duration
}

func newFeedServer(t *testing.T, body string) *feedServer {
	fs := &feedServer{body: []byte(body), status: 200, etag: `"v1"`}
	fs.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fs.requests.Add(1)
		fs.mu.Lock()
		fs.lastReq = r.Header.Clone()
		body, status, etag, delay := fs.body, fs.status, fs.etag, fs.delay
		fs.mu.Unlock()
		if delay > 0 {
			select {
			case <-time.After(delay):
			case <-r.Context().Done():
				return
			}
		}
		if status == 200 && etag != "" && r.Header.Get("If-None-Match") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
		if etag != "" {
			w.Header().Set("ETag", etag)
		}
		w.WriteHeader(status)
		w.Write(body)
	}))
	t.Cleanup(fs.Close)
	return fs
}

func (fs *feedServer) set(body string, status int, etag string) {
	fs.mu.Lock()
	fs.body, fs.status, fs.etag = []byte(body), status, etag
	fs.mu.Unlock()
}

func newTestManager(t *testing.T, dir string, opts Options, cfgs ...FeedConfig) *Manager {
	t.Helper()
	opts.CacheDir = dir
	opts.Logger = quiet
	m, err := NewManager(cfgs, opts)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { m.Close() })
	return m
}

func state(t *testing.T, m *Manager, name string) State {
	t.Helper()
	for _, s := range m.FeedStates() {
		if s.Name == name {
			return s
		}
	}
	t.Fatalf("no state for %s", name)
	return State{}
}

const listV1 = "http://bad.example/one\nevil.example\n"
const listV2 = "http://bad.example/two\nother.example\n203.0.113.5\n"

func TestRefreshAndCacheSurvivesRestart(t *testing.T) {
	srv := newFeedServer(t, listV1)
	dir := t.TempDir()
	cfg := FeedConfig{Name: "list", Type: "plainlist", URL: srv.URL}

	m := newTestManager(t, dir, Options{}, cfg)
	if m.Indicators() != 0 {
		t.Fatal("indicators before the first refresh")
	}
	if err := m.Refresh(context.Background(), "list"); err != nil {
		t.Fatal(err)
	}
	if len(m.Lookup(KindURL, "http://BAD.example/one")) != 1 {
		t.Fatal("lookup after refresh failed")
	}
	st := state(t, m, "list")
	if st.Indicators != 2 || st.LastSuccess.IsZero() || st.LastError != "" || st.URL != srv.URL {
		t.Errorf("state = %+v", st)
	}

	// Second refresh is conditional; 304 keeps the data.
	if err := m.Refresh(context.Background(), "list"); err != nil {
		t.Fatal(err)
	}
	if got := srv.lastReq.Get("If-None-Match"); got != `"v1"` {
		t.Errorf("If-None-Match = %q", got)
	}
	if m.Indicators() != 2 {
		t.Error("304 lost the data")
	}

	// Restart without network: the cache is enough.
	srv.Close()
	m2 := newTestManager(t, dir, Options{}, cfg)
	if len(m2.Lookup(KindDomain, "evil.example")) != 1 {
		t.Fatal("cache not loaded after restart")
	}
	if st := state(t, m2, "list"); st.LastSuccess.IsZero() || st.LastUpdate.IsZero() {
		t.Errorf("times not restored from cache: %+v", st)
	}
	// Only one data file is kept.
	files, _ := filepath.Glob(filepath.Join(dir, "list-*.data"))
	if len(files) != 1 {
		t.Errorf("data files: %v", files)
	}
}

func TestRefreshFailureKeepsPreviousData(t *testing.T) {
	errorPage, _ := os.ReadFile("testdata/abusech_410.txt")
	tests := []struct {
		name    string
		setup   func(*feedServer)
		opts    Options
		wantErr string
	}{
		{"server error", func(s *feedServer) { s.set("oops", 500, "") }, Options{}, "HTTP 500: oops"},
		{"gone", func(s *feedServer) { s.set(string(errorPage), 410, "") }, Options{}, "HTTP 410: 410 Gone"},
		{"error page with 200", func(s *feedServer) { s.set("<html><body>Service unavailable</body></html>\n", 200, `"v2"`) }, Options{}, "no indicators"},
		{"too large", func(s *feedServer) { s.set(strings.Repeat("a.example\n", 1000), 200, `"v2"`) }, Options{MaxBytes: 1000}, "size limit"},
		{"timeout", func(s *feedServer) { s.set(listV2, 200, `"v2"`); s.delay = time.Second }, Options{Timeout: 50 * time.Millisecond}, "deadline exceeded"},
		{"server down", func(s *feedServer) { s.Close() }, Options{}, "connect"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newFeedServer(t, listV1)
			m := newTestManager(t, t.TempDir(), tt.opts, FeedConfig{Name: "list", Type: "plainlist", URL: srv.URL})
			if err := m.Refresh(context.Background(), "list"); err != nil {
				t.Fatal(err)
			}
			before := state(t, m, "list").LastSuccess
			tt.setup(srv)
			err := m.Refresh(context.Background(), "list")
			if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("err = %v, want %q", err, tt.wantErr)
			}
			if len(m.Lookup(KindURL, "http://bad.example/one")) != 1 {
				t.Error("previous data lost")
			}
			st := state(t, m, "list")
			if st.LastError == "" || !st.LastSuccess.Equal(before) || st.Indicators != 2 {
				t.Errorf("state = %+v", st)
			}
		})
	}
}

func TestCorruptCache(t *testing.T) {
	tests := []struct {
		name    string
		corrupt func(t *testing.T, dir string)
	}{
		{"data changed", func(t *testing.T, dir string) {
			files, _ := filepath.Glob(filepath.Join(dir, "list-*.data"))
			os.WriteFile(files[0], []byte("http://injected.example/\n"), 0o600)
		}},
		{"data truncated", func(t *testing.T, dir string) {
			files, _ := filepath.Glob(filepath.Join(dir, "list-*.data"))
			os.Truncate(files[0], 5)
		}},
		{"data missing", func(t *testing.T, dir string) {
			files, _ := filepath.Glob(filepath.Join(dir, "list-*.data"))
			os.Remove(files[0])
		}},
		{"meta not JSON", func(t *testing.T, dir string) {
			os.WriteFile(filepath.Join(dir, "list.meta.json"), []byte("{garbage"), 0o600)
		}},
		{"meta points outside", func(t *testing.T, dir string) {
			os.WriteFile(filepath.Join(dir, "list.meta.json"), []byte(`{"file":"../../etc/passwd"}`), 0o600)
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			srv := newFeedServer(t, listV1)
			dir := t.TempDir()
			cfg := FeedConfig{Name: "list", Type: "plainlist", URL: srv.URL}
			m := newTestManager(t, dir, Options{}, cfg)
			if err := m.Refresh(context.Background(), "list"); err != nil {
				t.Fatal(err)
			}
			m.Close()
			tt.corrupt(t, dir)

			m2 := newTestManager(t, dir, Options{}, cfg)
			if n := m2.Indicators(); n != 0 {
				t.Fatalf("%d indicators from a corrupt cache", n)
			}
			if st := state(t, m2, "list"); !strings.HasPrefix(st.LastError, "cache: ") {
				t.Errorf("LastError = %q", st.LastError)
			}
			// No validators from a bad cache: the next refresh downloads.
			if err := m2.Refresh(context.Background(), "list"); err != nil {
				t.Fatal(err)
			}
			if srv.lastReq.Get("If-None-Match") != "" {
				t.Error("conditional request on top of a corrupt cache")
			}
			if len(m2.Lookup(KindURL, "http://bad.example/one")) != 1 || state(t, m2, "list").LastError != "" {
				t.Error("refresh did not recover")
			}
		})
	}
}

func TestConcurrentLookupDuringSwap(t *testing.T) {
	srv := newFeedServer(t, listV1)
	m := newTestManager(t, t.TempDir(), Options{}, FeedConfig{Name: "list", Type: "plainlist", URL: srv.URL})
	if err := m.Refresh(context.Background(), "list"); err != nil {
		t.Fatal(err)
	}
	stop := make(chan struct{})
	var wg sync.WaitGroup
	var bad atomic.Int32
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for {
				select {
				case <-stop:
					return
				default:
				}
				// Each snapshot is either v1 or v2, never a mix and never empty.
				s := m.feeds[0].set.Load()
				_, one := s.Get(KindURL, "http://bad.example/one")
				_, two := s.Get(KindURL, "http://bad.example/two")
				if one == two {
					bad.Add(1)
				}
				m.Lookup(KindURL, "http://bad.example/one")
				m.LookupDomain("x.evil.example")
				m.FeedStates()
			}
		}()
	}
	for i := 0; i < 30; i++ {
		body, etag := listV2, `"v2"`
		if i%2 == 1 {
			body, etag = listV1, `"v1"`
		}
		srv.set(body, 200, etag)
		if err := m.Refresh(context.Background(), "list"); err != nil {
			t.Error(err)
		}
	}
	close(stop)
	wg.Wait()
	if bad.Load() > 0 {
		t.Errorf("%d snapshots were neither v1 nor v2", bad.Load())
	}
}

func TestDomainRules(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "list.txt")
	os.WriteFile(list, []byte(strings.Join([]string{
		"evil.example",            // registrable domain
		"bad.sub.example.co.uk",   // deep entry
		"user-page.github.io",     // one page on shared hosting
		"github.io",               // public suffix (private section): dropped
		"co.uk",                   // public suffix: dropped
		"storage.googleapis.com",  // shared hosting from the built-in list: dropped
		"blogspot.com",            // public suffix
		"bad-bucket.custom-cdn.example",
		"https://user-page.github.io/phish.html",
		"198.51.100.7",
	}, "\n")), 0o600)
	m := newTestManager(t, dir, Options{SharedHosting: []string{"custom-cdn.example"}},
		FeedConfig{Name: "lab", Type: "plainlist", Path: list})

	tests := []struct {
		host string
		want []string // matched indicators
	}{
		{"evil.example", []string{"evil.example"}},
		{"login.secure.EVIL.example.", []string{"evil.example"}},
		{"notevil.example", nil},
		{"evil.example.org", nil},
		{"x.bad.sub.example.co.uk", []string{"bad.sub.example.co.uk"}},
		{"sub.example.co.uk", nil}, // parent of the entry, not a child
		{"example.co.uk", nil},
		{"user-page.github.io", []string{"user-page.github.io"}},
		{"a.user-page.github.io", []string{"user-page.github.io"}},
		{"other-user.github.io", nil},
		{"github.io", nil},
		{"anyone.blogspot.com", nil},
		{"storage.googleapis.com", nil},
		{"bad-bucket.custom-cdn.example", []string{"bad-bucket.custom-cdn.example"}},
		{"other.custom-cdn.example", nil},
		{"198.51.100.7", []string{"198.51.100.7"}},
		{"[::ffff:198.51.100.7]", []string{"198.51.100.7"}},
		{"co.uk", nil},
		{"", nil},
	}
	for _, tt := range tests {
		hits := m.LookupDomain(tt.host)
		var got []string
		for _, h := range hits {
			got = append(got, h.Indicator)
		}
		if strings.Join(got, ",") != strings.Join(tt.want, ",") {
			t.Errorf("LookupDomain(%q) = %v, want %v", tt.host, got, tt.want)
		}
	}
	if st := state(t, m, "lab"); st.Indicators != 6 {
		t.Errorf("indicators = %d, want 6 (public suffixes and shared hosting dropped)", st.Indicators)
	}
	if len(m.Lookup(KindURL, "https://user-page.github.io/phish.html")) != 1 {
		t.Error("exact URL on shared hosting must match")
	}
	if len(m.Lookup(KindURL, "https://user-page.github.io/other.html")) != 0 {
		t.Error("other URL on the same host matched as URL")
	}
}

func TestFileFeedReloads(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "list.txt")
	os.WriteFile(list, []byte("evil.example\n"), 0o600)
	// No cache_dir needed for local files.
	m, err := NewManager([]FeedConfig{{Name: "lab", Type: "plainlist", Path: list}}, Options{Logger: quiet})
	if err != nil {
		t.Fatal(err)
	}
	if len(m.LookupDomain("evil.example")) != 1 {
		t.Fatal("file not loaded at start")
	}
	os.WriteFile(list, []byte("other.example\nthird.example\n"), 0o600)
	os.Chtimes(list, time.Now().Add(time.Minute), time.Now().Add(time.Minute))
	if err := m.Refresh(context.Background(), "lab"); err != nil {
		t.Fatal(err)
	}
	if len(m.LookupDomain("evil.example")) != 0 || len(m.LookupDomain("other.example")) != 1 {
		t.Fatal("file change not picked up")
	}
	os.Remove(list)
	if err := m.Refresh(context.Background(), "lab"); err == nil {
		t.Fatal("missing file not reported")
	}
	if len(m.LookupDomain("other.example")) != 1 || state(t, m, "lab").LastError == "" {
		t.Fatal("missing file dropped the data or left no error")
	}
}

func TestAuthKey(t *testing.T) {
	var gotPath, gotKey atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath.Store(r.URL.Path)
		gotKey.Store(r.Header.Get("Auth-Key"))
		w.WriteHeader(403)
		io.WriteString(w, "forbidden\n")
	}))
	defer srv.Close()
	const key = "SECRETkey_0123456789"
	env := map[string]string{}
	getenv = func(k string) string { return env[k] }
	defer func() { getenv = os.Getenv }()

	cfg := FeedConfig{Name: "urlhaus", URL: srv.URL + "/v2/files/exports/{key}/recent.csv"}

	// No key: the feed stays disabled and says what is missing.
	m := newTestManager(t, t.TempDir(), Options{}, cfg)
	st := state(t, m, "urlhaus")
	if !st.Disabled || !strings.Contains(st.LastError, "URLHAUS_AUTH_KEY or ABUSECH_AUTH_KEY") {
		t.Errorf("state without key = %+v", st)
	}
	if err := m.Refresh(context.Background(), "urlhaus"); err == nil {
		t.Error("refresh of a disabled feed succeeded")
	}

	env["ABUSECH_AUTH_KEY"] = key
	m = newTestManager(t, t.TempDir(), Options{}, cfg)
	err := m.Refresh(context.Background(), "urlhaus")
	if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
		t.Fatalf("err = %v", err)
	}
	if gotPath.Load() != "/v2/files/exports/"+key+"/recent.csv" || gotKey.Load() != key {
		t.Errorf("path %v, header %v", gotPath.Load(), gotKey.Load())
	}
	st = state(t, m, "urlhaus")
	if strings.Contains(st.URL, key) || !strings.Contains(st.URL, "{key}") {
		t.Errorf("display URL leaks or lost the placeholder: %s", st.URL)
	}

	// Connection errors quote the URL; the key must not end up in the state.
	srv.Close()
	err = m.Refresh(context.Background(), "urlhaus")
	if err == nil || strings.Contains(err.Error(), key) || strings.Contains(state(t, m, "urlhaus").LastError, key) {
		t.Errorf("key leaked into error: %v", err)
	}
	if !strings.Contains(err.Error(), "REDACTED") {
		t.Errorf("error = %v", err)
	}

	env["ABUSECH_AUTH_KEY"] = "bad/../key"
	if _, err := New(cfg); err == nil || !strings.Contains(err.Error(), "unexpected characters") {
		t.Errorf("key with path characters: %v", err)
	}
}

func TestRedirectDropsKeyOnOtherHost(t *testing.T) {
	var leaked atomic.Value
	leaked.Store("")
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked.Store(r.Header.Get("Auth-Key"))
		io.WriteString(w, "http://bad.example/x\n")
	}))
	defer other.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+"/feed", http.StatusFound)
	}))
	defer first.Close()
	// Different port on 127.0.0.1 counts as a different host.
	src := Source{URL: first.URL, Header: http.Header{"Auth-Key": {"k"}}}
	path, _, err := download(context.Background(), newHTTPClient(), src, t.TempDir(), 1<<20, nil)
	if err != nil {
		t.Fatal(err)
	}
	os.Remove(path)
	if leaked.Load() != "" {
		t.Error("Auth-Key sent to another host after a redirect")
	}
}

func TestZipExport(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("full.csv")
	data, _ := os.ReadFile("testdata/threatfox_recent.csv")
	w.Write(data)
	zw.Close()
	srv := newFeedServer(t, buf.String())
	getenv = func(string) string { return "testkey123456" }
	defer func() { getenv = os.Getenv }()
	m := newTestManager(t, t.TempDir(), Options{}, FeedConfig{Name: "threatfox", URL: srv.URL + "/{key}/full.csv.zip"})
	if err := m.Refresh(context.Background(), "threatfox"); err != nil {
		t.Fatal(err)
	}
	if len(m.Lookup(KindIP, "198.51.100.23")) != 1 {
		t.Error("zip export not parsed")
	}
}

func TestStartRefreshesInBackground(t *testing.T) {
	srv := newFeedServer(t, listV1)
	m := newTestManager(t, t.TempDir(), Options{}, FeedConfig{Name: "list", Type: "plainlist", URL: srv.URL})
	m.Start()
	deadline := time.Now().Add(5 * time.Second)
	for m.Indicators() == 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if m.Indicators() != 2 {
		t.Fatal("no background refresh after Start")
	}
	m.Close()
}

func TestManagerConfigErrors(t *testing.T) {
	for _, cfgs := range [][]FeedConfig{
		{{Name: "x", Type: "nosuch"}},
		{{Name: "../evil", Type: "plainlist", Path: "/dev/null"}},
		{{Name: "a", Type: "plainlist", Path: "/dev/null"}, {Name: "a", Type: "plainlist", Path: "/dev/null"}},
		{{Name: "a", Type: "plainlist"}},
	} {
		if _, err := NewManager(cfgs, Options{Logger: quiet}); err == nil {
			t.Errorf("%+v accepted", cfgs)
		}
	}
	if _, err := NewManager([]FeedConfig{{Name: "openphish"}}, Options{Logger: quiet}); err == nil {
		t.Error("URL feed without cache_dir accepted")
	}
}
