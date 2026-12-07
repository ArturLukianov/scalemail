// Command lab-aitm is an INERT stand-in for an adversary-in-the-middle
// (AiTM) phishing proxy of the Evilginx kind, for the Scalemail lab only.
// It is a reverse proxy that shows the victim the real Corp Login page under
// attacker host names and rewrites the upstream host name in the responses to
// the phishing host, the way Evilginx phishlets do.
//
// It is harmless by construction and MUST stay so:
//   - it proxies to exactly one upstream, the lab's genuine login host, and
//     refuses to be pointed at any other host;
//   - it never stores or logs request bodies, cookies, form fields or
//     credentials; it logs only the method, host, path and the decision;
//   - POSTs (where a real kit would capture the password and the session
//     cookie) are answered with a fixed page and discarded without being
//     read.
//
// Its only purpose is to measure, honestly, how the gateway's mail filtering
// does against such a proxy: which evasions defeat which detection stage. It
// captures nothing. See eval/results/aitm.md.
//
// This file holds the testable core (newServer and the handlers); main.go is
// the thin CLI around it.
package main

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"strings"
	"sync/atomic"
)

// Config is the YAML configuration (config.example.yaml). One process, one
// upstream, many lures, so that a single container serves every variant of
// the measurement.
type Config struct {
	// Upstream is the one base URL the proxy may fetch from, e.g.
	// http://login.corp.test. Any other upstream is refused at startup.
	Upstream string `yaml:"upstream"`
	// RewriteHost is the upstream host name rewritten to the phishing host
	// in responses. Defaults to the host of Upstream.
	RewriteHost string `yaml:"rewrite_host"`
	// HarmlessRedirect is where a request that does not hit a lure is sent
	// (Evilginx's redirect_url: scanners and the curious go to a real page).
	HarmlessRedirect string `yaml:"harmless_redirect"`
	// LabCIDRs classify a client as "inside the lab" for the arming control
	// endpoint. Nothing outside them may arm or disarm a lure.
	LabCIDRs []string `yaml:"lab_cidrs"`
	Lures    []Lure   `yaml:"lures"`
}

// Lure is one phishing URL and the evasions switched on for it. Each lure is
// a host plus an exact path; one host may carry several lures.
type Lure struct {
	Host string `yaml:"host"`
	Path string `yaml:"path"`
	// UpstreamPath is the page fetched from the upstream and shown to the
	// victim (default /login/). Use /login-js/ for the JavaScript-built form.
	UpstreamPath string `yaml:"upstream_path"`
	// HumanGate serves a "verify you are human" interstitial first; only a
	// click (a GET with ?verified=1) leads to the proxied page. This is the
	// Turnstile-style gate, not ClickFix: no clipboard, no paste-and-run.
	HumanGate bool `yaml:"human_gate"`
	// Delayed serves the harmless page until the lure is armed through the
	// control endpoint, to model a page armed after the mail is delivered.
	Delayed bool `yaml:"delayed"`
	// CloakSources are client addresses that get the harmless page (an
	// operator blocking a scanner range, e.g. the gateway's page checker).
	CloakSources []string `yaml:"cloak_sources"`
	// RedirectTo makes this lure a redirector hop: it 302s to RedirectTo
	// instead of proxying, to model a link on another host that bounces to
	// the real lure.
	RedirectTo string `yaml:"redirect_to"`

	armed atomic.Bool // set by the control endpoint; read on every request
}

func (l *Lure) key() string { return l.Host + l.Path }

// server routes requests to lures and proxies armed, uncloaked, gate-passed
// GETs to the one upstream.
type server struct {
	cfg      Config
	upstream *url.URL
	proxy    *httputil.ReverseProxy
	labNets  []*net.IPNet
	lures    map[string]*Lure // by host+path
	log      *slog.Logger
}

type phishHostKey struct{}

// newServer validates the configuration and builds the proxy. transport may
// be nil for the default; tests pass one that reaches their httptest upstream.
func newServer(cfg Config, transport http.RoundTripper, log *slog.Logger) (*server, error) {
	if log == nil {
		log = slog.Default()
	}
	up, err := url.Parse(strings.TrimSpace(cfg.Upstream))
	if err != nil || up.Host == "" || (up.Scheme != "http" && up.Scheme != "https") {
		return nil, fmt.Errorf("lab-aitm: upstream must be an http(s) URL, got %q", cfg.Upstream)
	}
	if cfg.RewriteHost == "" {
		cfg.RewriteHost = up.Hostname()
	}
	s := &server{cfg: cfg, upstream: up, lures: map[string]*Lure{}, log: log}
	for _, c := range cfg.LabCIDRs {
		_, n, err := net.ParseCIDR(c)
		if err != nil {
			return nil, fmt.Errorf("lab-aitm: lab_cidrs %q: %w", c, err)
		}
		s.labNets = append(s.labNets, n)
	}
	for i := range cfg.Lures {
		l := &cfg.Lures[i]
		if l.UpstreamPath == "" {
			l.UpstreamPath = "/login/"
		}
		if !l.Delayed {
			l.armed.Store(true)
		}
		s.lures[l.key()] = l
	}
	s.proxy = &httputil.ReverseProxy{
		Director:       s.director,
		ModifyResponse: s.rewriteResponse,
		Transport:      transport,
		ErrorLog:       nil,
		ErrorHandler: func(w http.ResponseWriter, _ *http.Request, err error) {
			s.log.Warn("lab-aitm: upstream error", "error", err)
			http.Error(w, "upstream unavailable", http.StatusBadGateway)
		},
	}
	return s, nil
}

// director rewrites every proxied request to the one allowed upstream,
// whatever host the victim asked for. It is the guarantee that the proxy
// never fetches from an attacker-named host.
func (s *server) director(r *http.Request) {
	phish := r.Context().Value(phishHostKey{}).(string)
	up := r.Context().Value(upstreamPathKey{}).(string)
	r.URL.Scheme = s.upstream.Scheme
	r.URL.Host = s.upstream.Host
	r.Host = s.upstream.Host
	r.URL.Path = up
	r.URL.RawQuery = ""
	r.Header.Set("Host", s.upstream.Host)
	// A real kit forwards the victim's cookies to the upstream to ride the
	// session. This stand-in strips them: it rides nothing.
	r.Header.Del("Cookie")
	r.Header.Set("X-Forwarded-For-Phish", phish) // for ModifyResponse only
}

type upstreamPathKey struct{}

// serveMux is the entry handler. It is the http.Handler the CLI serves.
func (s *server) handler() http.Handler {
	return http.HandlerFunc(s.serve)
}

func (s *server) serve(w http.ResponseWriter, r *http.Request) {
	host := hostOnly(r.Host)
	lure := s.lures[host+r.URL.Path]
	if lure == nil {
		// Evilginx's redirect_url: anything but the exact lure goes to a
		// harmless page. The page check's fetch asks for the exact lure URL
		// from the mail, so this does not hide the lure from it.
		s.log.Info("lab-aitm", "host", host, "path", clip(r.URL.Path), "action", "redirect-harmless")
		http.Redirect(w, r, s.cfg.HarmlessRedirect, http.StatusFound)
		return
	}

	// POST (where a real kit captures the password and the session): the
	// body is never read. It is discarded and a fixed page is returned.
	if r.Method == http.MethodPost {
		s.log.Info("lab-aitm", "host", host, "path", clip(r.URL.Path), "action", "post-discarded")
		writeHTML(w, http.StatusOK, postedPage)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}

	if lure.RedirectTo != "" {
		s.log.Info("lab-aitm", "host", host, "path", clip(r.URL.Path), "action", "redirector-hop")
		http.Redirect(w, r, lure.RedirectTo, http.StatusFound)
		return
	}
	if !lure.armed.Load() {
		s.log.Info("lab-aitm", "host", host, "path", clip(r.URL.Path), "action", "not-armed")
		writeHTML(w, http.StatusOK, harmlessPage)
		return
	}
	if s.cloaked(lure, r) {
		s.log.Info("lab-aitm", "host", host, "path", clip(r.URL.Path), "action", "cloaked")
		writeHTML(w, http.StatusOK, harmlessPage)
		return
	}
	if lure.HumanGate && r.URL.Query().Get("verified") != "1" {
		s.log.Info("lab-aitm", "host", host, "path", clip(r.URL.Path), "action", "human-gate")
		writeHTML(w, http.StatusOK, gatePage(r.URL.Path))
		return
	}

	// Proxy the genuine page to the victim.
	s.log.Info("lab-aitm", "host", host, "path", clip(r.URL.Path), "action", "proxied", "upstream_path", lure.UpstreamPath)
	ctx := r.Context()
	ctx = withValue(ctx, phishHostKey{}, host)
	ctx = withValue(ctx, upstreamPathKey{}, lure.UpstreamPath)
	s.proxy.ServeHTTP(w, r.WithContext(ctx))
}

// cloaked reports whether the client should get the harmless page: a
// configured source address, or a request that does not look like a browser.
func (s *server) cloaked(l *Lure, r *http.Request) bool {
	src := clientIP(r)
	for _, c := range l.CloakSources {
		if c == src {
			return true
		}
	}
	if len(l.CloakSources) == 0 {
		return false
	}
	ua := strings.ToLower(r.Header.Get("User-Agent"))
	if ua == "" {
		return true
	}
	for _, bad := range []string{"curl", "wget", "python", "go-http", "libwww", "scrapy", "bot", "spider"} {
		if strings.Contains(ua, bad) {
			return true
		}
	}
	return false
}

// rewriteResponse rewrites the upstream host name to the phishing host in the
// body and the Location/Set-Cookie headers, as a phishlet does, so the
// victim's browser would stay on the phishing host. (Nothing is captured.)
func (s *server) rewriteResponse(resp *http.Response) error {
	phish := resp.Request.Header.Get("X-Forwarded-For-Phish")
	if phish == "" {
		return nil
	}
	up := s.cfg.RewriteHost
	resp.Header.Del("X-Forwarded-For-Phish")
	rewrite := func(v string) string { return strings.ReplaceAll(v, up, phish) }
	if loc := resp.Header.Get("Location"); loc != "" {
		resp.Header.Set("Location", rewrite(loc))
	}
	if sc := resp.Header.Values("Set-Cookie"); len(sc) > 0 {
		for i, v := range sc {
			sc[i] = strings.ReplaceAll(v, "domain="+up, "domain="+phish)
		}
	}
	ct := resp.Header.Get("Content-Type")
	if !strings.HasPrefix(ct, "text/html") && !strings.HasPrefix(ct, "text/plain") &&
		!strings.Contains(ct, "javascript") {
		return nil
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	resp.Body.Close()
	if err != nil {
		return err
	}
	body = bytes.ReplaceAll(body, []byte(up), []byte(phish))
	resp.Body = io.NopCloser(bytes.NewReader(body))
	resp.ContentLength = int64(len(body))
	resp.Header.Set("Content-Length", fmt.Sprintf("%d", len(body)))
	return nil
}

// arm and disarm change a delayed lure's state. They are reached only through
// the control endpoint, which accepts lab clients only.
func (s *server) setArmed(host, path string, armed bool) bool {
	l := s.lures[host+path]
	if l == nil || !l.Delayed {
		return false
	}
	l.armed.Store(armed)
	return true
}

func (s *server) fromLab(r *http.Request) bool {
	ip := net.ParseIP(clientIP(r))
	if ip == nil {
		return false
	}
	for _, n := range s.labNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// control is the lab-only admin handler (a separate listener): arm or disarm
// a delayed lure. It changes no victim-facing behaviour other than arming.
func (s *server) control() http.Handler {
	mux := http.NewServeMux()
	set := func(armed bool) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !s.fromLab(r) {
				http.Error(w, "lab only", http.StatusForbidden)
				return
			}
			if s.setArmed(hostOnly(r.PathValue("host")), "/"+r.PathValue("path"), armed) {
				fmt.Fprintf(w, "ok %v\n", armed)
				return
			}
			http.Error(w, "no such delayed lure", http.StatusNotFound)
		}
	}
	// The lure path follows the host, without its leading slash, e.g.
	// POST /arm/secure-vault.test/armed  -> lure path /armed
	mux.HandleFunc("POST /arm/{host}/{path...}", set(true))
	mux.HandleFunc("POST /disarm/{host}/{path...}", set(false))
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { io.WriteString(w, "ok\n") })
	return mux
}

func clientIP(r *http.Request) string {
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func hostOnly(h string) string {
	if host, _, err := net.SplitHostPort(h); err == nil {
		return host
	}
	return h
}

func clip(s string) string {
	if len(s) > 120 {
		return s[:120] + "..."
	}
	return s
}

func writeHTML(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	io.WriteString(w, body)
}
