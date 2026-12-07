// Package ioc is the built-in plugin "ioc": it matches the URLs, domains,
// addresses and attachment hashes of a message against indicator feeds held
// in memory by internal/feeds. It makes no network request while a message
// is processed; the feeds refresh in the background.
package ioc

import (
	"context"
	"fmt"
	"strings"
	"time"
	"unicode"

	"scalemail/internal/core"
	"scalemail/internal/feeds"
	"scalemail/internal/plugins"
)

const (
	RuleURL    = "IOC-URL-MATCH"
	RuleDomain = "IOC-DOMAIN-MATCH"
	RuleIP     = "IOC-IP-MATCH"
	RuleHash   = "IOC-HASH-MATCH"
)

// Settings is the "settings" block of the plugin's configuration entry.
type Settings struct {
	// CacheDir keeps the last good download of each feed across restarts.
	CacheDir string `yaml:"cache_dir"`
	// Refresh is the default interval between downloads of a feed.
	Refresh time.Duration `yaml:"refresh"`
	// DownloadTimeout bounds one download.
	DownloadTimeout time.Duration `yaml:"download_timeout"`
	// MaxBytes bounds one download.
	MaxBytes int64 `yaml:"max_bytes"`
	// Feeds lists adapter names (urlhaus, threatfox, openphish) or mappings,
	// see feeds.FeedConfig.
	Feeds []feeds.FeedConfig `yaml:"feeds"`
	// SharedHosting adds domains that never match as domains to the
	// built-in list (github.io, docs.google.com, ...).
	SharedHosting []string `yaml:"shared_hosting"`
	// MaxFindings bounds the findings for one message.
	MaxFindings int `yaml:"max_findings"`
}

func DefaultSettings() Settings {
	return Settings{
		CacheDir:    "/var/lib/scalemail/feeds",
		Refresh:     time.Hour,
		MaxFindings: 20,
	}
}

func init() {
	plugins.Register("ioc", func(decode func(into any) error) (core.Plugin, error) {
		s := DefaultSettings()
		if err := decode(&s); err != nil {
			return nil, fmt.Errorf("ioc settings: %w", err)
		}
		p, err := New(s)
		if err != nil {
			return nil, err
		}
		// The registry has no start or stop hook, so the refresh loops start
		// here and run until Close or the end of the process.
		p.feeds.Start()
		return p, nil
	})
}

// Plugin matches artifacts against feeds. It implements feeds.StateProvider
// for the API and io.Closer to stop the refresh loops.
type Plugin struct {
	feeds       *feeds.Manager
	maxFindings int
}

var (
	_ core.Plugin         = (*Plugin)(nil)
	_ feeds.StateProvider = (*Plugin)(nil)
)

// New builds the plugin and loads the feed caches without starting the
// background refresh; the registered factory starts it.
func New(s Settings) (*Plugin, error) {
	m, err := feeds.NewManager(s.Feeds, feeds.Options{
		CacheDir:      s.CacheDir,
		Refresh:       s.Refresh,
		Timeout:       s.DownloadTimeout,
		MaxBytes:      s.MaxBytes,
		SharedHosting: s.SharedHosting,
	})
	if err != nil {
		return nil, fmt.Errorf("ioc: %w", err)
	}
	return NewWithManager(m, s.MaxFindings), nil
}

// NewWithManager wraps an existing feed manager.
func NewWithManager(m *feeds.Manager, maxFindings int) *Plugin {
	if maxFindings <= 0 {
		maxFindings = 20
	}
	return &Plugin{feeds: m, maxFindings: maxFindings}
}

func (p *Plugin) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        "ioc",
		Version:     "1.0.0",
		Description: "Matches URLs, domains, IP addresses and attachment hashes against cached threat-intelligence feeds",
		Rules: []core.RuleInfo{
			{ID: RuleURL, Description: "A URL in the message is listed by an indicator feed", DefaultSeverity: core.SeverityCritical},
			{ID: RuleDomain, Description: "A domain in the message, or its parent domain, is listed by an indicator feed", DefaultSeverity: core.SeverityCritical},
			{ID: RuleIP, Description: "An IP address in the message or its delivery path is listed by an indicator feed", DefaultSeverity: core.SeverityCritical},
			{ID: RuleHash, Description: "The SHA-256 of an attachment is listed by an indicator feed", DefaultSeverity: core.SeverityCritical},
		},
	}
}

// FeedStates implements feeds.StateProvider.
func (p *Plugin) FeedStates() []feeds.State { return p.feeds.FeedStates() }

// Close stops the background refresh.
func (p *Plugin) Close() error { return p.feeds.Close() }

// Bounds on the work done for one message, whatever it contains.
const (
	maxArtifactsPerType = 1000
	maxIDsPerFinding    = 50
	maxValueLen         = 200
)

// match is one finding being built: a feed entry and the artifacts that hit it.
type match struct {
	rule    string
	hit     feeds.Hit
	via     string // what in the message matched, for the evidence
	ids     []string
	seenIDs map[string]bool
}

func (p *Plugin) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	var (
		order   []*match
		byKey   = map[string]*match{}
		perType = map[core.ArtifactType]int{}
		lookups int
	)
	add := func(rule string, hits []feeds.Hit, a core.Artifact, via string) {
		for _, h := range hits {
			key := rule + "\x00" + h.Feed + "\x00" + h.Indicator
			mt := byKey[key]
			if mt == nil {
				if len(order) >= p.maxFindings {
					continue
				}
				mt = &match{rule: rule, hit: h, via: via, seenIDs: map[string]bool{}}
				byKey[key] = mt
				order = append(order, mt)
			}
			if a.ID != "" && !mt.seenIDs[a.ID] && len(mt.ids) < maxIDsPerFinding {
				mt.seenIDs[a.ID] = true
				mt.ids = append(mt.ids, a.ID)
			}
		}
	}
	host := func(a core.Artifact, h, what string, skipFeeds []feeds.Hit) {
	hits:
		for _, hit := range p.feeds.LookupDomain(h) {
			for _, s := range skipFeeds {
				if s.Feed == hit.Feed {
					continue hits
				}
			}
			rule := RuleDomain
			if hit.Kind == feeds.KindIP {
				rule = RuleIP
			}
			via := fmt.Sprintf("%s %q", what, h)
			if c, _ := feeds.CanonDomain(h); rule == RuleDomain && hit.Indicator != c {
				via += " (subdomain of the listed domain)"
			}
			add(rule, []feeds.Hit{hit}, a, via)
		}
	}

	// URLs first, so that the domain artifacts taken from them (Location
	// "url:<id>") know which feeds already listed the whole URL.
	exactByURL := map[string][]feeds.Hit{}
	for pass := 0; pass < 2; pass++ {
		for _, a := range m.Artifacts {
			if (a.Type == core.ArtifactURL) != (pass == 0) {
				continue
			}
			if perType[a.Type] >= maxArtifactsPerType {
				continue
			}
			perType[a.Type]++
			if lookups++; lookups%64 == 0 {
				if err := ctx.Err(); err != nil {
					return core.Delta{}, err
				}
			}
			v := a.Canonical()
			switch a.Type {
			case core.ArtifactURL:
				canon, h, ok := feeds.CanonURL(v)
				if !ok {
					continue
				}
				exact := p.feeds.Lookup(feeds.KindURL, canon)
				add(RuleURL, exact, a, fmt.Sprintf("URL %q", canon))
				// A feed that lists the URL itself and its domain would score
				// the same link twice; another feed listing the host still adds.
				host(a, h, "host of URL", exact)
				if a.ID != "" && len(exact) > 0 {
					exactByURL[a.ID] = exact
				}
			case core.ArtifactDomain:
				var skip []feeds.Hit
				if id, ok := strings.CutPrefix(a.Location, "url:"); ok {
					skip = exactByURL[id]
				}
				host(a, v, "domain", skip)
				if ascii := a.Attrs["ascii"]; ascii != "" && !strings.EqualFold(ascii, v) {
					host(a, ascii, "domain", skip)
				}
			case core.ArtifactEmail:
				if i := strings.LastIndexByte(v, '@'); i >= 0 {
					host(a, strings.TrimRight(v[i+1:], ">"), "domain of address", nil)
				}
			case core.ArtifactIP:
				add(RuleIP, p.feeds.Lookup(feeds.KindIP, v), a, fmt.Sprintf("IP address %q", v))
			case core.ArtifactHash:
				add(RuleHash, p.feeds.Lookup(feeds.KindSHA256, v), a, "attachment hash")
			case core.ArtifactAttachment:
				if h := a.Attrs["sha256"]; h != "" {
					add(RuleHash, p.feeds.Lookup(feeds.KindSHA256, h), a, fmt.Sprintf("attachment %q", a.Value))
				}
			}
		}
	}

	d := core.Delta{Metrics: map[string]float64{
		"indicators": float64(p.feeds.Indicators()),
		"matches":    float64(len(order)),
	}}
	for _, mt := range order {
		p.feeds.RecordMatch(mt.hit.Feed)
		d.Findings = append(d.Findings, core.Finding{
			RuleID:      mt.rule,
			Severity:    core.SeverityCritical,
			Title:       title(mt),
			Evidence:    evidence(mt),
			ArtifactIDs: mt.ids,
		})
	}
	return d, nil
}

func title(mt *match) string {
	what := map[string]string{RuleURL: "URL", RuleDomain: "Domain", RuleIP: "IP address", RuleHash: "Attachment hash"}[mt.rule]
	t := fmt.Sprintf("%s listed by feed %s", what, mt.hit.Feed)
	if mt.hit.Meta.Threat != "" {
		t += " (" + clean(mt.hit.Meta.Threat) + ")"
	}
	return t
}

func evidence(mt *match) string {
	var b strings.Builder
	fmt.Fprintf(&b, "feed %s lists %s %q", mt.hit.Feed, mt.hit.Kind, clean(mt.hit.Indicator))
	var meta []string
	if t := mt.hit.Meta.Threat; t != "" {
		meta = append(meta, "threat "+clean(t))
	}
	if mw := mt.hit.Meta.Malware; mw != "" {
		meta = append(meta, "malware "+clean(mw))
	}
	if d, ok := mt.hit.Meta.FirstSeenDate(); ok {
		meta = append(meta, "first seen "+d.Format("2006-01-02"))
	}
	if len(meta) > 0 {
		b.WriteString(" (" + strings.Join(meta, ", ") + ")")
	}
	b.WriteString("; matched " + clean(mt.via))
	return b.String()
}

// clean makes a value safe for a one-line plain-text field: no control
// characters, bounded length. Values may come from the message or the feed.
func clean(s string) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if len(s) > maxValueLen {
		s = strings.ToValidUTF8(s[:maxValueLen], "") + "..."
	}
	return s
}
