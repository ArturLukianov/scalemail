// Package api serves the REST API of api/openapi.yaml and the web UI.
//
// There is no login: the listener is meant for loopback only. What protects
// it from a web page in the operator's browser is that state-changing
// requests need a JSON content type or a custom header (a cross-site page
// cannot send either without a CORS preflight, which is never answered),
// and that the Host header must be an IP address or localhost, which stops
// DNS rebinding.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"log/slog"
	"mime"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"scalemail/internal/config"
	"scalemail/internal/store"
	"scalemail/internal/summary"
)

// Store is the part of the store the API reads.
type Store interface {
	ListMessages(ctx context.Context, f store.Filter) (store.Page, error)
	GetMessage(ctx context.Context, id string) (*store.Message, error)
	Overview(ctx context.Context, since time.Time, bucket time.Duration) (*store.Overview, error)
	PluginStats(ctx context.Context, since time.Time) (map[string]*store.PluginAgg, error)
	RuleCounts(ctx context.Context, since time.Time) ([]store.RuleCount, error)
	CountsBetween(ctx context.Context, from, to time.Time) (store.WindowCounts, error)
	RuleCountsBetween(ctx context.Context, from, to time.Time) ([]store.RuleCount, error)
	SenderDomains(ctx context.Context, from, to time.Time, dispositions []string) ([]store.DomainCount, error)
	HeldCount(ctx context.Context) (int64, error)
}

// Quarantine is what the API does with held mail; *quarantine.Q.
type Quarantine interface {
	Release(ctx context.Context, id string) error
	Delete(ctx context.Context, id string) error
	Open(ctx context.Context, id string) (io.ReadCloser, int64, error)
}

type Options struct {
	Store      Store
	Quarantine Quarantine
	Config     *config.Config
	Plugins    PluginProvider // optional
	Feeds      FeedProvider   // optional
	Context    ContextService // optional; the company context
	// UI holds the front end with index.html at its root; default is the
	// embedded placeholder page.
	UI     fs.FS
	Logger *slog.Logger
	// AllowedHosts are extra Host header values (without port) accepted
	// besides IP addresses and localhost, e.g. a reverse proxy's name.
	AllowedHosts []string
	// RequestTimeout bounds the work for one API request; default 30s.
	RequestTimeout time.Duration
	// Summary words the dashboard digest with a model; nil when off.
	Summary *summary.Writer
}

// CSRFHeader is the custom header that lets a state-changing request without
// a JSON body through.
const CSRFHeader = "X-Requested-With"

const maxBody = 64 << 10

const (
	cspAPI = "default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'"
	cspUI  = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; " +
		"font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; " +
		"form-action 'self'; frame-ancestors 'none'"
)

type server struct {
	opts Options
	log  *slog.Logger
}

// New returns the handler for the API under /api and the UI under /.
func New(opts Options) http.Handler {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.UI == nil {
		opts.UI = placeholderUI()
	}
	if opts.RequestTimeout <= 0 {
		opts.RequestTimeout = 30 * time.Second
	}
	s := &server{opts: opts, log: opts.Logger}

	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/messages", s.listMessages)
	mux.HandleFunc("GET /api/messages/{id}", s.getMessage)
	mux.HandleFunc("DELETE /api/messages/{id}", s.deleteMessage)
	mux.HandleFunc("POST /api/messages/{id}/release", s.releaseMessage)
	mux.HandleFunc("GET /api/messages/{id}/raw", s.rawMessage)
	mux.HandleFunc("GET /api/stats/overview", s.overview)
	mux.HandleFunc("GET /api/stats/plugins", s.pluginStats)
	mux.HandleFunc("GET /api/stats/summary", s.summary)
	mux.HandleFunc("POST /api/stats/summary/rewrite", s.rewriteSummary)
	mux.HandleFunc("GET /api/rules", s.rules)
	mux.HandleFunc("GET /api/feeds", s.feeds)
	mux.HandleFunc("GET /api/config", s.policy)
	mux.HandleFunc("GET /api/context", s.getContext)
	mux.HandleFunc("PUT /api/context", s.putContext)
	mux.HandleFunc("DELETE /api/context", s.deleteContext)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, r *http.Request) {
		writeError(w, http.StatusNotFound, "not found")
	})
	mux.Handle("/", s.ui())
	return s.guard(mux)
}

// NewServer wraps h in an http.Server with timeouts suited to the API.
func NewServer(addr string, h http.Handler, log *slog.Logger) *http.Server {
	if log == nil {
		log = slog.Default()
	}
	return &http.Server{
		Addr:              addr,
		Handler:           h,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       30 * time.Second,
		WriteTimeout:      2 * time.Minute, // raw downloads of large messages
		IdleTimeout:       2 * time.Minute,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelWarn),
	}
}

// guard applies the rules every request passes: security headers, Host
// check, cross-site protection, body limit, timeout and panic recovery.
func (s *server) guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		isAPI := r.URL.Path == "/api" || strings.HasPrefix(r.URL.Path, "/api/")
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "no-referrer")
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Cross-Origin-Resource-Policy", "same-origin")
		if isAPI {
			h.Set("Content-Security-Policy", cspAPI)
			h.Set("Cache-Control", "no-store")
		} else {
			h.Set("Content-Security-Policy", cspUI)
		}

		if !s.hostAllowed(r.Host) {
			writeError(w, http.StatusForbidden, "host not allowed")
			return
		}
		if !safeMethod(r.Method) {
			if msg := crossSite(r); msg != "" {
				writeError(w, http.StatusForbidden, msg)
				return
			}
		}
		r.Body = http.MaxBytesReader(w, r.Body, maxBody)

		defer func() {
			if v := recover(); v != nil {
				if v == http.ErrAbortHandler {
					panic(v)
				}
				s.log.Error("api: panic", "path", r.URL.Path, "panic", v)
				writeError(w, http.StatusInternalServerError, "internal error")
			}
		}()
		if isAPI {
			ctx, cancel := context.WithTimeout(r.Context(), s.opts.RequestTimeout)
			defer cancel()
			r = r.WithContext(ctx)
		}
		next.ServeHTTP(w, r)
	})
}

func safeMethod(m string) bool {
	return m == http.MethodGet || m == http.MethodHead || m == http.MethodOptions
}

// crossSite returns why a state-changing request is refused, or "".
func crossSite(r *http.Request) string {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "", "same-origin", "none":
	default:
		return "cross-site request refused"
	}
	if o := r.Header.Get("Origin"); o != "" {
		// "null" parses with an empty host and is refused too.
		if u, err := url.Parse(o); err != nil || !strings.EqualFold(u.Host, r.Host) {
			return "cross-origin request refused"
		}
	}
	if r.Header.Get(CSRFHeader) != "" {
		return ""
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err == nil && mt == "application/json" {
		return ""
	}
	return "state-changing requests need Content-Type: application/json or the " + CSRFHeader + " header"
}

func (s *server) hostAllowed(hostport string) bool {
	host := hostport
	if h, _, err := net.SplitHostPort(hostport); err == nil {
		host = h
	}
	host = strings.TrimSuffix(strings.Trim(host, "[]"), ".")
	if host == "" {
		return false
	}
	if net.ParseIP(host) != nil || strings.EqualFold(host, "localhost") {
		return true
	}
	for _, a := range s.opts.AllowedHosts {
		if strings.EqualFold(a, host) {
			return true
		}
	}
	return false
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	enc := json.NewEncoder(w)
	_ = enc.Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

// internalError logs the cause and tells the client nothing about it.
func (s *server) internalError(w http.ResponseWriter, r *http.Request, err error) {
	if errors.Is(err, context.DeadlineExceeded) {
		writeError(w, http.StatusServiceUnavailable, "request timed out")
		return
	}
	s.log.Error("api", "method", r.Method, "path", r.URL.Path, "error", err)
	writeError(w, http.StatusInternalServerError, "internal error")
}
