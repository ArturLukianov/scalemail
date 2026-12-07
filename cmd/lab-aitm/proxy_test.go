package main

import (
	"bytes"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// upstream is a stand-in for the genuine login host. It records whether a
// request body ever reached it (it must not, for the discarded POST) and
// serves a page that names the upstream host, so host rewriting is visible.
func newUpstream(t *testing.T) (*httptest.Server, *bytes.Buffer) {
	t.Helper()
	bodies := &bytes.Buffer{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(bodies, r.Body)
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		io.WriteString(w, `<html><body><form action="http://login.corp.test/auth" method="post">`+
			`<input type="password" name="pass"></form>`+
			`<p>Sign in at login.corp.test</p></body></html>`)
	}))
	t.Cleanup(srv.Close)
	return srv, bodies
}

// logSink captures the server's log so a test can assert nothing sensitive is
// written and read the decision for a request.
func logSink() (*slog.Logger, *bytes.Buffer) {
	buf := &bytes.Buffer{}
	return slog.New(slog.NewTextHandler(buf, &slog.HandlerOptions{Level: slog.LevelDebug})), buf
}

func testServer(t *testing.T, up string, lures []Lure) (*server, *bytes.Buffer) {
	t.Helper()
	log, buf := logSink()
	cfg := Config{Upstream: up, RewriteHost: "login.corp.test",
		HarmlessRedirect: "http://login.corp.test/", LabCIDRs: []string{"10.77.0.0/24"}, Lures: lures}
	// The transport dials the httptest upstream regardless of the rewritten
	// host, because the director sets r.URL.Host to the upstream's host:port.
	s, err := newServer(cfg, http.DefaultTransport, log)
	if err != nil {
		t.Fatal(err)
	}
	return s, buf
}

// get issues a GET against the victim handler with the given Host and path.
func get(t *testing.T, h http.Handler, host, path, remote, ua string) *http.Response {
	t.Helper()
	r := httptest.NewRequest(http.MethodGet, "http://"+host+path, nil)
	r.Host = host
	r.RemoteAddr = remote
	if ua != "" {
		r.Header.Set("User-Agent", ua)
	}
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, r)
	return rec.Result()
}

func body(t *testing.T, resp *http.Response) string {
	t.Helper()
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	return string(b)
}

const browserUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/131.0"

func TestHostRewriting(t *testing.T) {
	up, _ := newUpstream(t)
	s, _ := testServer(t, up.URL, []Lure{{Host: "mail-portal.test", Path: "/auth"}})
	resp := get(t, s.handler(), "mail-portal.test", "/auth", "10.77.0.20:1234", browserUA)
	page := body(t, resp)
	if resp.StatusCode != 200 {
		t.Fatalf("status %d", resp.StatusCode)
	}
	if !strings.Contains(page, "mail-portal.test") {
		t.Errorf("phishing host not written into the page:\n%s", page)
	}
	if strings.Contains(page, "login.corp.test") {
		t.Errorf("upstream host leaked into the page:\n%s", page)
	}
	if !strings.Contains(page, `type="password"`) {
		t.Errorf("the proxied page lost its password field:\n%s", page)
	}
}

func TestLureToken(t *testing.T) {
	up, _ := newUpstream(t)
	s, _ := testServer(t, up.URL, []Lure{{Host: "secure-vault.test", Path: "/t/8f3c1a9e7b5d4206"}})
	// Exact lure path: the real page.
	if resp := get(t, s.handler(), "secure-vault.test", "/t/8f3c1a9e7b5d4206", "10.77.0.20:1", browserUA); resp.StatusCode != 200 ||
		!strings.Contains(body(t, resp), `type="password"`) {
		t.Errorf("exact lure token did not serve the page")
	}
	// Any other path: redirect to the harmless page.
	resp := get(t, s.handler(), "secure-vault.test", "/other", "10.77.0.20:1", browserUA)
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://login.corp.test/" {
		t.Errorf("non-lure path not redirected to the harmless page: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestCloaking(t *testing.T) {
	up, _ := newUpstream(t)
	s, _ := testServer(t, up.URL, []Lure{{Host: "secure-vault.test", Path: "/cloak", CloakSources: []string{"10.77.0.22"}}})
	// The cloaked source gets the harmless page, no password field.
	if page := body(t, get(t, s.handler(), "secure-vault.test", "/cloak", "10.77.0.22:9", browserUA)); strings.Contains(page, "password") {
		t.Errorf("cloaked source still got the credential page")
	}
	// Another source with a browser UA gets the real page.
	if page := body(t, get(t, s.handler(), "secure-vault.test", "/cloak", "10.77.0.99:9", browserUA)); !strings.Contains(page, `type="password"`) {
		t.Errorf("uncloaked source did not get the real page")
	}
	// A non-browser UA is cloaked too.
	if page := body(t, get(t, s.handler(), "secure-vault.test", "/cloak", "10.77.0.99:9", "curl/8.0")); strings.Contains(page, "password") {
		t.Errorf("non-browser request was not cloaked")
	}
}

func TestHumanGate(t *testing.T) {
	up, _ := newUpstream(t)
	s, _ := testServer(t, up.URL, []Lure{{Host: "secure-vault.test", Path: "/gate", HumanGate: true}})
	page := body(t, get(t, s.handler(), "secure-vault.test", "/gate", "10.77.0.20:1", browserUA))
	if strings.Contains(page, `type="password"`) || !strings.Contains(page, "Verify you are human") {
		t.Errorf("gate did not show the interstitial:\n%s", page)
	}
	// With the verified flag, the real page.
	if page := body(t, get(t, s.handler(), "secure-vault.test", "/gate?verified=1", "10.77.0.20:1", browserUA)); !strings.Contains(page, `type="password"`) {
		t.Errorf("gate did not pass with verified=1")
	}
}

func TestDelayedArming(t *testing.T) {
	up, _ := newUpstream(t)
	s, _ := testServer(t, up.URL, []Lure{{Host: "secure-vault.test", Path: "/armed", Delayed: true}})
	// Before arming: harmless.
	if page := body(t, get(t, s.handler(), "secure-vault.test", "/armed", "10.77.0.20:1", browserUA)); strings.Contains(page, "password") {
		t.Errorf("delayed lure served the real page before arming")
	}
	// Arm it through the control endpoint (lab source only).
	arm := httptest.NewRequest(http.MethodPost, "http://aitm:8081/arm/secure-vault.test/armed", nil)
	arm.RemoteAddr = "10.77.0.66:5"
	rec := httptest.NewRecorder()
	s.control().ServeHTTP(rec, arm)
	if rec.Code != 200 {
		t.Fatalf("arm failed: %d %s", rec.Code, rec.Body.String())
	}
	if page := body(t, get(t, s.handler(), "secure-vault.test", "/armed", "10.77.0.20:1", browserUA)); !strings.Contains(page, `type="password"`) {
		t.Errorf("armed lure did not serve the real page")
	}
	// A client outside the lab cannot arm or disarm.
	out := httptest.NewRequest(http.MethodPost, "http://aitm:8081/disarm/secure-vault.test/armed", nil)
	out.RemoteAddr = "8.8.8.8:5"
	rec = httptest.NewRecorder()
	s.control().ServeHTTP(rec, out)
	if rec.Code != http.StatusForbidden {
		t.Errorf("outside client was allowed to disarm: %d", rec.Code)
	}
}

func TestRedirectorHop(t *testing.T) {
	up, _ := newUpstream(t)
	s, _ := testServer(t, up.URL, []Lure{{Host: "click-track.test", Path: "/r", RedirectTo: "http://secure-vault.test/auth"}})
	resp := get(t, s.handler(), "click-track.test", "/r", "10.77.0.20:1", browserUA)
	if resp.StatusCode != http.StatusFound || resp.Header.Get("Location") != "http://secure-vault.test/auth" {
		t.Errorf("redirector did not hop: %d %q", resp.StatusCode, resp.Header.Get("Location"))
	}
}

func TestPostDiscardedAndNothingLogged(t *testing.T) {
	up, bodies := newUpstream(t)
	s, logbuf := testServer(t, up.URL, []Lure{{Host: "mail-portal.test", Path: "/auth"}})
	r := httptest.NewRequest(http.MethodPost, "http://mail-portal.test/auth",
		strings.NewReader("user=alice@corp.test&pass=hunter2secret"))
	r.Host = "mail-portal.test"
	r.RemoteAddr = "10.77.0.20:1"
	r.Header.Set("Cookie", "session=topsecretcookie")
	rec := httptest.NewRecorder()
	s.handler().ServeHTTP(rec, r)
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), "inert") {
		t.Errorf("POST not answered with the fixed page: %d %s", rec.Code, rec.Body.String())
	}
	if bodies.Len() != 0 {
		t.Errorf("the POST body reached the upstream: %q", bodies.String())
	}
	logs := logbuf.String()
	for _, secret := range []string{"hunter2secret", "topsecretcookie", "pass="} {
		if strings.Contains(logs, secret) {
			t.Errorf("a credential or cookie was logged: %q in\n%s", secret, logs)
		}
	}
	if !strings.Contains(logs, "post-discarded") {
		t.Errorf("the discard was not recorded:\n%s", logs)
	}
}

// TestUpstreamIsFixed is the inertness guarantee: whatever host the victim
// asks for, the proxy fetches only from the one configured upstream.
func TestUpstreamIsFixed(t *testing.T) {
	up, _ := newUpstream(t)
	s, _ := testServer(t, up.URL, []Lure{
		{Host: "mail-portal.test", Path: "/auth"},
		{Host: "evil-anything.test", Path: "/auth"},
	})
	for _, host := range []string{"mail-portal.test", "evil-anything.test"} {
		page := body(t, get(t, s.handler(), host, "/auth", "10.77.0.20:1", browserUA))
		if !strings.Contains(page, `type="password"`) {
			t.Errorf("%s: proxied page missing; upstream may not have been reached", host)
		}
	}
}
