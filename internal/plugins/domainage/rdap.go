package domainage

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// RDAP (RFC 9082 queries, RFC 9083 responses) replaces WHOIS for domain
// registration data. The IANA bootstrap file (RFC 9224) says which server
// answers for which TLD; a domain query is GET <base>domain/<name>.

var (
	errNoServer    = errors.New("no RDAP server for this TLD")
	errNotFound    = errors.New("domain not found in RDAP")
	errNoDate      = errors.New("RDAP answer has no registration date")
	errCoolingDown = errors.New("RDAP server is rate limiting us; waiting")
	errTooLarge    = errors.New("RDAP answer exceeds the size limit")
)

const (
	defaultCooldown = time.Minute
	maxCooldown     = time.Hour
	// bootstrapRetry is the least time between two failed bootstrap
	// downloads, so that an unreachable IANA does not cost a request per mail.
	bootstrapRetry  = 10 * time.Minute
	maxBootstrap    = 1 << 20
	maxRedirects    = 3
	rdapContentType = "application/rdap+json, application/json;q=0.9"
	userAgent       = "scalemail-domain-age/1.0"
)

// rdapClient looks up registration dates. It is safe for concurrent use.
type rdapClient struct {
	http             *http.Client
	bootstrapURL     string
	bootstrapFile    string
	bootstrapRefresh time.Duration
	servers          map[string]string // suffix ("test", "co.uk") -> base URL ending in "/"
	maxBody          int64
	now              func() time.Time
	log              *slog.Logger

	mu          sync.Mutex
	boot        map[string]string // TLD -> base URL ending in "/"
	bootAt      time.Time         // when the bootstrap in memory was downloaded
	bootTried   time.Time         // last download attempt
	bootRunning bool

	coolMu sync.Mutex
	cool   map[string]time.Time // server host -> no requests before this time
}

func newRDAPClient(s Settings, log *slog.Logger) *rdapClient {
	c := &rdapClient{
		http:             newHTTPClient(),
		bootstrapURL:     s.BootstrapURL,
		bootstrapFile:    s.BootstrapFile,
		bootstrapRefresh: s.BootstrapRefresh,
		servers:          map[string]string{},
		maxBody:          s.MaxResponseBytes,
		now:              time.Now,
		log:              log,
		cool:             map[string]time.Time{},
	}
	for suffix, base := range s.Servers {
		c.servers[strings.Trim(strings.ToLower(suffix), ".")] = withSlash(base)
	}
	return c
}

func withSlash(s string) string {
	if !strings.HasSuffix(s, "/") {
		return s + "/"
	}
	return s
}

// newHTTPClient follows a few redirects (registries move their RDAP
// service) and only to http(s). No cookies, no proxy from the environment
// surprises beyond what the operator set for the gateway.
func newHTTPClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= maxRedirects {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
				return fmt.Errorf("redirect to scheme %q", req.URL.Scheme)
			}
			return nil
		},
	}
}

// overrideFor returns the configured server for the longest matching
// suffix of domain.
func (c *rdapClient) overrideFor(domain string) (string, bool) {
	d := domain
	for {
		if base, ok := c.servers[d]; ok {
			return base, true
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			return "", false
		}
		d = d[i+1:]
	}
}

// hasOverride reports whether a server is configured for domain.
func (c *rdapClient) hasOverride(domain string) bool {
	_, ok := c.overrideFor(domain)
	return ok
}

// serverFor returns the RDAP base URL for domain, from the overrides or
// the bootstrap file.
func (c *rdapClient) serverFor(domain string) (string, bool) {
	if base, ok := c.overrideFor(domain); ok {
		return base, true
	}
	tld := domain[strings.LastIndexByte(domain, '.')+1:]
	c.mu.Lock()
	defer c.mu.Unlock()
	base, ok := c.boot[tld]
	return base, ok
}

// loadBootstrapFile reads the cached bootstrap file, if any.
func (c *rdapClient) loadBootstrapFile() error {
	if c.bootstrapFile == "" {
		return nil
	}
	f, err := os.Open(c.bootstrapFile)
	if err != nil {
		return err
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return err
	}
	m, err := parseBootstrap(io.LimitReader(f, maxBootstrap+1))
	if err != nil {
		return fmt.Errorf("%s: %w", c.bootstrapFile, err)
	}
	c.mu.Lock()
	c.boot, c.bootAt = m, st.ModTime()
	c.mu.Unlock()
	return nil
}

// maybeRefreshBootstrap starts a background download when the bootstrap
// is missing or older than the refresh interval. Never blocks.
func (c *rdapClient) maybeRefreshBootstrap() {
	if c.bootstrapURL == "" {
		return
	}
	now := c.now()
	c.mu.Lock()
	stale := c.boot == nil || now.Sub(c.bootAt) > c.bootstrapRefresh
	if !stale || c.bootRunning || now.Sub(c.bootTried) < bootstrapRetry {
		c.mu.Unlock()
		return
	}
	c.bootRunning, c.bootTried = true, now
	c.mu.Unlock()
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := c.refreshBootstrap(ctx); err != nil {
			c.log.Warn("domain-age: RDAP bootstrap download failed", "url", c.bootstrapURL, "error", err)
		}
	}()
}

// refreshBootstrap downloads the bootstrap file, and on success keeps it
// in memory and on disk.
func (c *rdapClient) refreshBootstrap(ctx context.Context) error {
	defer func() {
		c.mu.Lock()
		c.bootRunning = false
		c.mu.Unlock()
	}()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.bootstrapURL, nil)
	if err != nil {
		return err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("Accept", "application/json")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBootstrap+1))
	if err != nil {
		return err
	}
	if len(data) > maxBootstrap {
		return errTooLarge
	}
	m, err := parseBootstrap(strings.NewReader(string(data)))
	if err != nil {
		return err
	}
	c.mu.Lock()
	c.boot, c.bootAt = m, c.now()
	c.mu.Unlock()
	if c.bootstrapFile != "" {
		if err := writeFileAtomic(c.bootstrapFile, data); err != nil {
			c.log.Warn("domain-age: cannot keep the RDAP bootstrap file", "path", c.bootstrapFile, "error", err)
		}
	}
	c.log.Info("domain-age: RDAP bootstrap loaded", "tlds", len(m))
	return nil
}

// parseBootstrap reads the IANA DNS bootstrap file:
//
//	{"services": [[["com","net"], ["https://rdap.verisign.com/com/v1/"]], ...]}
//
// For each TLD it keeps the first https URL, else the first http one.
func parseBootstrap(r io.Reader) (map[string]string, error) {
	var doc struct {
		Services [][][]string `json:"services"`
	}
	dec := json.NewDecoder(r)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("bootstrap: %w", err)
	}
	out := map[string]string{}
	for _, svc := range doc.Services {
		if len(svc) < 2 {
			continue
		}
		base := ""
		for _, u := range svc[1] {
			pu, err := url.Parse(u)
			if err != nil || pu.Host == "" || (pu.Scheme != "https" && pu.Scheme != "http") {
				continue
			}
			if pu.Scheme == "https" {
				base = pu.String()
				break
			}
			if base == "" {
				base = pu.String()
			}
		}
		if base == "" {
			continue
		}
		for _, tld := range svc[0] {
			tld = strings.Trim(strings.ToLower(tld), ".")
			if tld == "" || strings.ContainsAny(tld, "/ ") {
				continue
			}
			if _, dup := out[tld]; !dup {
				out[tld] = withSlash(base)
			}
		}
	}
	if len(out) == 0 {
		return nil, errors.New("bootstrap: no services")
	}
	return out, nil
}

// lookup asks the RDAP server for domain (ASCII, registrable) and returns
// its registration date.
func (c *rdapClient) lookup(ctx context.Context, domain string) (time.Time, error) {
	base, ok := c.serverFor(domain)
	if !ok {
		c.maybeRefreshBootstrap()
		return time.Time{}, errNoServer
	}
	u, err := url.Parse(base + "domain/" + url.PathEscape(domain))
	if err != nil {
		return time.Time{}, err
	}
	if c.coolingDown(u.Host) {
		return time.Time{}, errCoolingDown
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return time.Time{}, err
	}
	req.Header.Set("Accept", rdapContentType)
	req.Header.Set("User-Agent", userAgent)
	resp, err := c.http.Do(req)
	if err != nil {
		return time.Time{}, err
	}
	defer resp.Body.Close()
	switch resp.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return time.Time{}, errNotFound
	case http.StatusTooManyRequests:
		c.startCooldown(u.Host, parseRetryAfter(resp.Header.Get("Retry-After"), c.now()))
		return time.Time{}, errCoolingDown
	default:
		return time.Time{}, fmt.Errorf("RDAP HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, c.maxBody+1))
	if err != nil {
		return time.Time{}, err
	}
	if int64(len(data)) > c.maxBody {
		return time.Time{}, errTooLarge
	}
	return parseDomain(data, domain, c.now())
}

func (c *rdapClient) coolingDown(host string) bool {
	c.coolMu.Lock()
	defer c.coolMu.Unlock()
	until, ok := c.cool[host]
	if !ok {
		return false
	}
	if c.now().Before(until) {
		return true
	}
	delete(c.cool, host)
	return false
}

// startCooldown stops requests to one server for a while. Registries rate
// limit per client, and each one has its own limit, so one registry's 429
// does not stop lookups at the others.
func (c *rdapClient) startCooldown(host string, wait time.Duration) {
	if wait <= 0 {
		wait = defaultCooldown
	}
	wait = min(wait, maxCooldown)
	c.coolMu.Lock()
	c.cool[host] = c.now().Add(wait)
	c.coolMu.Unlock()
	c.log.Warn("domain-age: RDAP server asked us to slow down", "server", host, "wait", wait.String())
}

func parseRetryAfter(v string, now time.Time) time.Duration {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0
	}
	if s, err := strconv.Atoi(v); err == nil && s >= 0 {
		return time.Duration(s) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return t.Sub(now)
	}
	return 0
}

// rdapDomain is the part of an RFC 9083 domain object we read.
type rdapDomain struct {
	ObjectClassName string `json:"objectClassName"`
	LDHName         string `json:"ldhName"`
	Events          []struct {
		Action string `json:"eventAction"`
		Date   string `json:"eventDate"`
	} `json:"events"`
}

// parseDomain returns the registration date of an RDAP domain object.
// With several registration events (a domain dropped and registered
// again) the latest counts: that is when the current holder got it.
func parseDomain(data []byte, domain string, now time.Time) (time.Time, error) {
	var d rdapDomain
	if err := json.Unmarshal(data, &d); err != nil {
		return time.Time{}, fmt.Errorf("RDAP answer: %w", err)
	}
	if d.ObjectClassName != "" && !strings.EqualFold(d.ObjectClassName, "domain") {
		return time.Time{}, fmt.Errorf("RDAP answer is a %q object", clip(d.ObjectClassName, 40))
	}
	if d.LDHName != "" && !strings.EqualFold(strings.TrimSuffix(d.LDHName, "."), domain) {
		return time.Time{}, fmt.Errorf("RDAP answer is about %q", clip(d.LDHName, 80))
	}
	var reg time.Time
	for _, e := range d.Events {
		if !strings.EqualFold(e.Action, "registration") {
			continue
		}
		t, ok := parseDate(e.Date, now)
		if ok && t.After(reg) {
			reg = t
		}
	}
	if reg.IsZero() {
		return time.Time{}, errNoDate
	}
	return reg, nil
}

var dateLayouts = []string{
	time.RFC3339Nano,
	"2006-01-02T15:04:05Z0700",
	"2006-01-02T15:04:05.999999999",
	"2006-01-02 15:04:05",
	"2006-01-02",
}

// earliestRegistration is before any domain could be registered (the
// first .com in March 1985), so older dates are errors.
var earliestRegistration = time.Date(1985, 1, 1, 0, 0, 0, 0, time.UTC)

// parseDate reads an RFC 3339 date as RFC 9083 asks, and the variants some
// registries send (no zone, a space, date only). A date in the future or
// before 1985 is refused.
func parseDate(s string, now time.Time) (time.Time, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 64 {
		return time.Time{}, false
	}
	for _, l := range dateLayouts {
		if t, err := time.Parse(l, s); err == nil {
			t = t.UTC()
			if t.Before(earliestRegistration) || t.After(now.Add(24*time.Hour)) {
				return time.Time{}, false
			}
			return t, true
		}
	}
	return time.Time{}, false
}

func clip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after the rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}
