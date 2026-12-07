// Package domainage is the built-in plugin "domain-age": it looks up when
// the sender's domain and the domains of the links in a message were
// registered (RDAP) and flags domains that are only days or weeks old,
// which is typical of phishing infrastructure.
//
// Only the registrable domain ("evil.example", never the URL or the
// address) is sent to the registry's RDAP server. Results are cached, so a
// domain is asked about at most once per cache lifetime. A domain without
// an answer is unknown, and unknown is not suspicious.
package domainage

import (
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/sync/singleflight"

	"scalemail/internal/core"
	"scalemail/internal/plugins"
	"scalemail/internal/plugins/normalize"
)

const (
	RuleSender = "DOMAIN-NEW-SENDER"
	RuleLink   = "DOMAIN-NEW-LINK"

	// maxRuleScore keeps one rule below the quarantine threshold (10 in
	// every shipped configuration): a young domain is a reason to look
	// closer, not proof.
	maxRuleScore = 9
)

// Threshold scores a domain younger than Days days. Score 0 makes an info
// finding that is shown but adds nothing.
type Threshold struct {
	Days  int `yaml:"days"`
	Score int `yaml:"score"`
}

// Settings is the "settings" block of the plugin's configuration entry.
type Settings struct {
	// Thresholds, any order; the smallest matching Days wins.
	Thresholds []Threshold `yaml:"thresholds"`
	// MaxLookups bounds the RDAP requests for one message (cache hits are
	// free). Sender domains come first, then link domains in order.
	MaxLookups int `yaml:"max_lookups"`
	// LookupTimeout bounds one RDAP request.
	LookupTimeout time.Duration `yaml:"lookup_timeout"`
	// Budget bounds the time one message waits for lookups; keep it well
	// below the plugin's timeout. Lookups still running carry on in the
	// background and fill the cache for the next message.
	Budget time.Duration `yaml:"budget"`
	// PositiveTTL is how long a registration date is kept; NegativeTTL
	// how long "no answer" (not found, no RDAP server, no date) is kept;
	// ErrorTTL how long a failed lookup (timeout, server error, malformed
	// answer) is kept.
	PositiveTTL time.Duration `yaml:"positive_ttl"`
	NegativeTTL time.Duration `yaml:"negative_ttl"`
	ErrorTTL    time.Duration `yaml:"error_ttl"`
	CacheSize   int           `yaml:"cache_size"`
	// CacheFile keeps the cache across restarts; empty keeps it in memory.
	CacheFile string `yaml:"cache_file"`
	// BootstrapURL is the IANA RDAP bootstrap file for domains;
	// BootstrapFile its copy on disk, downloaded again after
	// BootstrapRefresh. Empty BootstrapURL uses only Servers.
	BootstrapURL     string        `yaml:"bootstrap_url"`
	BootstrapFile    string        `yaml:"bootstrap_file"`
	BootstrapRefresh time.Duration `yaml:"bootstrap_refresh"`
	// Servers maps a TLD or other suffix to an RDAP base URL, ahead of the
	// bootstrap file. Needed for TLDs without RDAP in the bootstrap and
	// for the lab's .test zones.
	Servers map[string]string `yaml:"servers"`
	// SkipDomains are never looked up (and their subdomains).
	SkipDomains []string `yaml:"skip_domains"`
	// MaxResponseBytes bounds one RDAP answer.
	MaxResponseBytes int64 `yaml:"max_response_bytes"`
	// MaxConcurrent bounds RDAP requests in flight across all messages.
	MaxConcurrent int `yaml:"max_concurrent"`
}

func DefaultSettings() Settings {
	return Settings{
		Thresholds:       []Threshold{{Days: 7, Score: 5}, {Days: 30, Score: 3}, {Days: 90, Score: 0}},
		MaxLookups:       8,
		LookupTimeout:    1200 * time.Millisecond,
		Budget:           1500 * time.Millisecond,
		PositiveTTL:      30 * 24 * time.Hour,
		NegativeTTL:      6 * time.Hour,
		ErrorTTL:         10 * time.Minute,
		CacheSize:        20000,
		CacheFile:        "/var/lib/scalemail/domain-age/cache.json",
		BootstrapURL:     "https://data.iana.org/rdap/dns.json",
		BootstrapFile:    "/var/lib/scalemail/domain-age/rdap-dns.json",
		BootstrapRefresh: 7 * 24 * time.Hour,
		MaxResponseBytes: 256 << 10,
		MaxConcurrent:    8,
	}
}

func (s *Settings) validate() error {
	if len(s.Thresholds) == 0 {
		return fmt.Errorf("domain-age: thresholds: at least one is needed")
	}
	for _, t := range s.Thresholds {
		if t.Days <= 0 || t.Days > 3650 {
			return fmt.Errorf("domain-age: threshold days %d: use 1 to 3650", t.Days)
		}
		if t.Score < 0 || t.Score > maxRuleScore {
			return fmt.Errorf("domain-age: threshold score %d: use 0 to %d, one rule must not quarantine on its own", t.Score, maxRuleScore)
		}
	}
	if s.MaxLookups < 0 || s.LookupTimeout <= 0 || s.Budget <= 0 || s.CacheSize <= 0 ||
		s.PositiveTTL <= 0 || s.NegativeTTL <= 0 || s.ErrorTTL <= 0 || s.MaxResponseBytes <= 0 || s.MaxConcurrent <= 0 {
		return fmt.Errorf("domain-age: limits, timeouts and TTLs must be positive")
	}
	for k, v := range s.Servers {
		u, err := url.Parse(v)
		if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("domain-age: servers[%s]: %q is not an http(s) URL", k, v)
		}
	}
	return nil
}

func init() {
	plugins.Register("domain-age", func(decode func(into any) error) (core.Plugin, error) {
		s := DefaultSettings()
		if err := decode(&s); err != nil {
			return nil, fmt.Errorf("domain-age settings: %w", err)
		}
		p, err := New(s, slog.Default())
		if err != nil {
			return nil, err
		}
		p.Start()
		return p, nil
	})
}

// Plugin implements core.Plugin and io.Closer.
type Plugin struct {
	s     Settings
	rdap  *rdapClient
	cache *cache
	sf    singleflight.Group
	sem   chan struct{}
	skips []string // canonical skip_domains
	now   func() time.Time
	log   *slog.Logger

	stop     chan struct{}
	stopOnce sync.Once
	wg       sync.WaitGroup
}

var _ core.Plugin = (*Plugin)(nil)

// New builds the plugin and loads the caches from disk; Start begins the
// background work (bootstrap download, cache saving).
func New(s Settings, log *slog.Logger) (*Plugin, error) {
	if err := s.validate(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	sort.Slice(s.Thresholds, func(i, j int) bool { return s.Thresholds[i].Days < s.Thresholds[j].Days })
	p := &Plugin{
		s:     s,
		rdap:  newRDAPClient(s, log),
		cache: newCache(s.CacheSize),
		sem:   make(chan struct{}, s.MaxConcurrent),
		now:   time.Now,
		log:   log,
		stop:  make(chan struct{}),
	}
	for _, d := range s.SkipDomains {
		if _, a, ok := normalize.Domain(d); ok {
			p.skips = append(p.skips, a)
		}
	}
	for _, f := range []string{s.CacheFile, s.BootstrapFile} {
		if f == "" {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(f), 0o750); err != nil {
			log.Warn("domain-age: cannot create the cache directory; keeping the cache in memory", "path", f, "error", err)
		}
	}
	if s.CacheFile != "" {
		if err := p.cache.load(s.CacheFile, p.now(), 64<<20); err != nil && !os.IsNotExist(err) {
			log.Warn("domain-age: cache file ignored", "path", s.CacheFile, "error", err)
		}
	}
	if err := p.rdap.loadBootstrapFile(); err != nil && !os.IsNotExist(err) {
		log.Warn("domain-age: RDAP bootstrap file ignored", "error", err)
	}
	return p, nil
}

// Start downloads the bootstrap file if needed and saves the cache every
// minute. The registry has no start hook, so the factory calls it.
func (p *Plugin) Start() {
	p.rdap.maybeRefreshBootstrap()
	if p.s.CacheFile == "" {
		return
	}
	p.wg.Add(1)
	go func() {
		defer p.wg.Done()
		t := time.NewTicker(time.Minute)
		defer t.Stop()
		for {
			select {
			case <-p.stop:
				return
			case <-t.C:
				p.saveCache()
			}
		}
	}()
}

func (p *Plugin) saveCache() {
	if p.s.CacheFile == "" {
		return
	}
	if err := p.cache.save(p.s.CacheFile, p.now()); err != nil {
		p.log.Warn("domain-age: cannot save the cache", "path", p.s.CacheFile, "error", err)
	}
}

// Close stops the background work and saves the cache.
func (p *Plugin) Close() error {
	p.stopOnce.Do(func() { close(p.stop) })
	p.wg.Wait()
	p.saveCache()
	return nil
}

func (p *Plugin) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        "domain-age",
		Version:     "1.0.0",
		Description: "Looks up the registration date of the sender and link domains (RDAP) and flags recently registered ones",
		Rules: []core.RuleInfo{
			{ID: RuleSender, Description: "The domain of the From address, envelope sender or Reply-To was registered recently (RDAP registration date)", DefaultSeverity: core.SeverityWarning},
			{ID: RuleLink, Description: "A link or other domain in the message, not the sender's, was registered recently (RDAP registration date)", DefaultSeverity: core.SeverityWarning},
		},
	}
}

// skip reports whether a registrable domain must never be looked up: our
// own domains, the services and partners of the company context, the
// configured skip list, and reserved names without a configured server.
// Listed names are compared by registrable domain, so that a service
// listed as login.corp.test also covers corp.test.
func (p *Plugin) skip(org *core.OrgContext, domain string) bool {
	if reservedTLD(domain) && !p.rdap.hasOverride(domain) {
		return true
	}
	for _, d := range p.skips {
		if sameOrParent(domain, d) {
			return true
		}
	}
	if org == nil {
		return false
	}
	lists := [][]string{org.Domains, org.TrustedDomains}
	for _, s := range org.Services {
		lists = append(lists, s.Domains)
	}
	for _, s := range org.Partners {
		lists = append(lists, s.Domains)
	}
	for _, l := range lists {
		for _, d := range l {
			if listed, ok := registrable(d); ok && listed == domain {
				return true
			}
		}
	}
	return false
}

// sameOrParent reports whether d is p or a subdomain of p.
func sameOrParent(d, p string) bool {
	return d == p || strings.HasSuffix(d, "."+p)
}

// reservedTLDs are special-use names (RFC 2606, 6761, 6762, 7686, 9476)
// and names ICANN will not delegate; no registry answers for them.
var reservedTLDs = map[string]bool{
	"test": true, "example": true, "invalid": true, "localhost": true, "local": true,
	"onion": true, "arpa": true, "alt": true, "internal": true, "lan": true,
	"home": true, "corp": true, "mail": true, "localdomain": true,
}

func reservedTLD(domain string) bool {
	return reservedTLDs[domain[strings.LastIndexByte(domain, '.')+1:]]
}

// registrable returns the ASCII registrable domain of a host name, or
// false for an IP address, a bare public suffix or a malformed name.
func registrable(host string) (string, bool) {
	_, a, ok := normalize.Domain(host)
	if !ok || a == "" {
		return "", false
	}
	if _, err := netip.ParseAddr(strings.Trim(a, "[]")); err == nil {
		return "", false
	}
	r, err := publicsuffix.EffectiveTLDPlusOne(a)
	if err != nil {
		return "", false
	}
	return r, true
}

// senderLocations are where the sender's own domains appear.
var senderLocations = map[string]bool{
	"header.From": true, "header.Sender": true, "header.Reply-To": true,
	"header.Return-Path": true, "envelope.from": true,
}

// candidate is one registrable domain of the message.
type candidate struct {
	domain    string
	sender    bool
	wheres    []string
	artifacts []core.Artifact // domain artifacts that belong to it
	urlIDs    []string
}

const (
	maxCandidates   = 200
	maxWheres       = 8
	maxIDsInFinding = 50
)

func addWhere(c *candidate, w string) {
	if w != "" && len(c.wheres) < maxWheres && !slices.Contains(c.wheres, w) {
		c.wheres = append(c.wheres, w)
	}
}

// collect returns the registrable domains of the message, sender domains
// first, each once, in the order they appear.
func collect(m *core.Message) []*candidate {
	byDomain := map[string]*candidate{}
	var senders, links []*candidate
	get := func(d string, sender bool) *candidate {
		c := byDomain[d]
		if c == nil {
			if len(byDomain) >= maxCandidates {
				return nil
			}
			c = &candidate{domain: d, sender: sender}
			byDomain[d] = c
			if sender {
				senders = append(senders, c)
			} else {
				links = append(links, c)
			}
		}
		if sender && !c.sender {
			// Seen first as a link, then as the sender: it moves to the front group.
			c.sender = true
			links = slices.DeleteFunc(links, func(x *candidate) bool { return x == c })
			senders = append(senders, c)
		}
		return c
	}
	for _, a := range m.Artifacts {
		switch a.Type {
		case core.ArtifactDomain:
			h := a.Attrs["ascii"]
			if h == "" {
				h = a.Canonical()
			}
			d, ok := registrable(h)
			if !ok {
				continue
			}
			sender := senderLocations[a.Location]
			if c := get(d, sender); c != nil {
				addWhere(c, a.Location)
				if a.ID != "" && len(c.artifacts) < maxIDsInFinding {
					c.artifacts = append(c.artifacts, a)
				}
			}
		case core.ArtifactURL:
			h := urlHost(a)
			if h == "" {
				continue
			}
			d, ok := registrable(h)
			if !ok {
				continue
			}
			if c := get(d, false); c != nil {
				addWhere(c, a.Location)
				if a.ID != "" && len(c.urlIDs) < maxIDsInFinding {
					c.urlIDs = append(c.urlIDs, a.ID)
				}
			}
		}
	}
	return append(senders, links...)
}

// urlHost is the host of the URL to analyse: the normalizer's host, else
// the extractor's effective URL, else the URL as written.
func urlHost(a core.Artifact) string {
	if h := a.Attrs["host"]; h != "" {
		return h
	}
	raw := a.Attrs["effective"]
	if raw == "" {
		raw = a.Value
	}
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") {
		return ""
	}
	return u.Hostname()
}

// lookupResult is what one domain gave.
type lookupResult struct {
	registered time.Time
	fromCache  bool
	looked     bool // a network lookup was made or joined for this message
}

func (p *Plugin) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	start := p.now()
	cands := collect(m)
	results := make([]lookupResult, len(cands))
	var (
		pending                        []int
		skipped, capped, hit, noServer int
	)
	for i, c := range cands {
		if p.skip(m.Org, c.domain) {
			skipped++
			continue
		}
		if e, ok := p.cache.get(c.domain, start); ok {
			results[i] = lookupResult{registered: e.Registered, fromCache: true}
			hit++
			continue
		}
		if _, ok := p.rdap.serverFor(c.domain); !ok {
			// No request to make; the bootstrap may arrive later.
			p.rdap.maybeRefreshBootstrap()
			noServer++
			continue
		}
		if len(pending) >= p.s.MaxLookups {
			capped++
			continue
		}
		pending = append(pending, i)
	}

	if len(pending) > 0 {
		bctx, cancel := context.WithTimeout(ctx, p.s.Budget)
		var wg sync.WaitGroup
		for _, i := range pending {
			wg.Add(1)
			go func() {
				defer wg.Done()
				reg := p.resolve(bctx, cands[i].domain)
				results[i] = lookupResult{registered: reg, looked: true}
			}()
		}
		wg.Wait()
		cancel()
	}

	now := p.now()
	d := core.Delta{Annotations: map[string]string{}}
	var (
		unknown       int
		newest        *candidate
		newestAge     = -1
		senderHits    []scored
		linkHits      []scored
		senderDomains = map[string]bool{}
	)
	for _, c := range cands {
		if c.sender {
			senderDomains[c.domain] = true
		}
	}
	for i, c := range cands {
		r := results[i]
		if r.registered.IsZero() {
			if r.fromCache || r.looked {
				unknown++
			}
			continue
		}
		age := int(now.Sub(r.registered).Hours() / 24)
		if age < 0 {
			age = 0
		}
		if newestAge < 0 || age < newestAge {
			newest, newestAge = c, age
		}
		for _, a := range c.artifacts {
			na := a
			na.Attrs = make(map[string]string, len(a.Attrs)+2)
			for k, v := range a.Attrs {
				na.Attrs[k] = v
			}
			na.Attrs["registered"] = r.registered.Format("2006-01-02")
			na.Attrs["age_days"] = strconv.Itoa(age)
			d.Artifacts = append(d.Artifacts, na)
		}
		t, ok := p.tier(age)
		if !ok {
			continue
		}
		s := scored{c: c, age: age, reg: r.registered, t: t}
		if c.sender {
			senderHits = append(senderHits, s)
		} else if !senderDomains[c.domain] {
			linkHits = append(linkHits, s)
		}
	}
	if newest != nil {
		d.Annotations["domain.age.min_days"] = strconv.Itoa(newestAge)
		d.Annotations["domain.newest"] = newest.domain
	}
	if f, ok := finding(RuleSender, senderHits); ok {
		d.Findings = append(d.Findings, f)
	}
	if f, ok := finding(RuleLink, linkHits); ok {
		d.Findings = append(d.Findings, f)
	}
	d.Metrics = map[string]float64{
		"lookups":    float64(len(pending)),
		"cache_hits": float64(hit),
		"unknown":    float64(unknown),
		"skipped":    float64(skipped),
		"capped":     float64(capped),
		"no_server":  float64(noServer),
		"latency_ms": float64(p.now().Sub(start).Milliseconds()),
	}
	return d, nil
}

// resolve returns the registration date of domain, zero when unknown. One
// request per domain is in flight at a time, whatever the number of
// messages that need it; it runs on its own deadline so that a message
// giving up does not waste the answer, which goes to the cache.
func (p *Plugin) resolve(ctx context.Context, domain string) time.Time {
	ch := p.sf.DoChan(domain, func() (any, error) {
		lctx, cancel := context.WithTimeout(context.Background(), p.s.LookupTimeout)
		defer cancel()
		select {
		case p.sem <- struct{}{}:
		case <-lctx.Done():
			return time.Time{}, lctx.Err()
		}
		defer func() { <-p.sem }()
		reg, err := p.rdap.lookup(lctx, domain)
		now := p.now()
		switch {
		case err == nil:
			p.cache.put(entry{Domain: domain, Registered: reg, Expires: now.Add(p.s.PositiveTTL)})
		case err == errNotFound || err == errNoServer || err == errNoDate:
			p.cache.put(entry{Domain: domain, Expires: now.Add(p.s.NegativeTTL)})
		case err == errCoolingDown:
			// Not cached: the answer may come once the server lets us in.
		default:
			p.cache.put(entry{Domain: domain, Expires: now.Add(p.s.ErrorTTL)})
			p.log.Debug("domain-age: lookup failed", "domain", domain, "error", err)
		}
		return reg, err
	})
	select {
	case r := <-ch:
		reg, _ := r.Val.(time.Time)
		return reg
	case <-ctx.Done():
		return time.Time{}
	}
}

// tier returns the threshold an age falls under.
func (p *Plugin) tier(age int) (Threshold, bool) {
	for _, t := range p.s.Thresholds {
		if age < t.Days {
			return t, true
		}
	}
	return Threshold{}, false
}

type scored struct {
	c   *candidate
	age int
	reg time.Time
	t   Threshold
}

// finding makes one finding for the youngest domain of a group; the others
// are named in the evidence. One finding per rule, so that three new link
// domains do not score three times.
func finding(rule string, hits []scored) (core.Finding, bool) {
	if len(hits) == 0 {
		return core.Finding{}, false
	}
	sort.SliceStable(hits, func(i, j int) bool { return hits[i].age < hits[j].age })
	y := hits[0]
	what := "Sender domain"
	if rule == RuleLink {
		what = "Link domain"
	}
	f := core.Finding{
		RuleID:   rule,
		Severity: core.SeverityWarning,
		Score:    y.t.Score,
		Title:    fmt.Sprintf("%s registered %s ago", what, days(y.age)),
	}
	if y.t.Score == 0 {
		f.Severity = core.SeverityInfo
	}
	var parts []string
	seen := map[string]bool{}
	for _, h := range hits {
		parts = append(parts, fmt.Sprintf("%s registered %s (%s ago) in %s",
			h.c.domain, h.reg.Format("2006-01-02"), days(h.age), strings.Join(h.c.wheres, ", ")))
		for _, a := range h.c.artifacts {
			if !seen[a.ID] && len(f.ArtifactIDs) < maxIDsInFinding {
				seen[a.ID] = true
				f.ArtifactIDs = append(f.ArtifactIDs, a.ID)
			}
		}
		for _, id := range h.c.urlIDs {
			if !seen[id] && len(f.ArtifactIDs) < maxIDsInFinding {
				seen[id] = true
				f.ArtifactIDs = append(f.ArtifactIDs, id)
			}
		}
	}
	f.Evidence = clip(strings.Join(parts, "; "), 1000)
	return f, true
}

func days(n int) string {
	if n == 1 {
		return "1 day"
	}
	return strconv.Itoa(n) + " days"
}
