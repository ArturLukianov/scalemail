package api

import (
	"context"
	"errors"
	"net/http"
	"time"

	"scalemail/internal/summary"
)

// The written digest of the dashboard: what a window looked like against
// the one before it, from stored data only. The console turns it into a few
// lines; when a model is configured it can also word it (POST .../rewrite),
// from summary.Facts and nothing else.

const (
	digestTopRules = 3
	digestNewRules = 5
	digestDomains  = 3
	// A plugin is slow when its p95 reaches this share of its timeout.
	slowShare = 0.5
)

type digestRule struct {
	RuleID   string `json:"rule_id"`
	Count    int64  `json:"count"`
	Previous int64  `json:"previous"`
}

type digestDomain struct {
	Domain string `json:"domain"`
	Count  int64  `json:"count"`
}

type digestPlugin struct {
	Plugin    string  `json:"plugin"`
	Runs      int64   `json:"runs"`
	Errors    int64   `json:"errors"`
	P95Ms     float64 `json:"p95_ms"`
	TimeoutMs float64 `json:"timeout_ms"`
	Slow      bool    `json:"slow"`
}

type digest struct {
	Window                string           `json:"window"`
	From                  time.Time        `json:"from"`
	To                    time.Time        `json:"to"`
	Total                 int64            `json:"total"`
	PreviousTotal         int64            `json:"previous_total"`
	ByDisposition         map[string]int64 `json:"by_disposition"`
	PreviousByDisposition map[string]int64 `json:"previous_by_disposition"`
	Held                  int64            `json:"held"`
	TopRules              []digestRule     `json:"top_rules"`
	NewRules              []digestRule     `json:"new_rules"`
	SenderDomains         []digestDomain   `json:"sender_domains"`
	Plugins               []digestPlugin   `json:"plugins"`
	FeedsFailing          []string         `json:"feeds_failing"`
	Hash                  string           `json:"hash"`
	RewriteAvailable      bool             `json:"rewrite_available"`
}

type rewriteAnswer struct {
	Text      string    `json:"text"`
	Model     string    `json:"model"`
	Hash      string    `json:"hash"`
	Generated time.Time `json:"generated_at"`
	Cached    bool      `json:"cached"`
}

// buildDigest computes the digest of the window ending now.
func (s *server) buildDigest(ctx context.Context, r *http.Request, since string, win time.Duration) (*digest, error) {
	to := time.Now().UTC()
	from := to.Add(-win)
	prev := from.Add(-win)
	st := s.opts.Store

	cur, err := st.CountsBetween(ctx, from, to)
	if err != nil {
		return nil, err
	}
	old, err := st.CountsBetween(ctx, prev, from)
	if err != nil {
		return nil, err
	}
	d := &digest{
		Window: since, From: from, To: to,
		Total: cur.Total, PreviousTotal: old.Total,
		ByDisposition: cur.ByDisposition, PreviousByDisposition: old.ByDisposition,
		TopRules: []digestRule{}, NewRules: []digestRule{}, SenderDomains: []digestDomain{},
		Plugins: []digestPlugin{}, FeedsFailing: []string{},
		RewriteAvailable: s.opts.Summary.Enabled(),
	}
	if d.Held, err = st.HeldCount(ctx); err != nil {
		return nil, err
	}

	rules, err := st.RuleCountsBetween(ctx, from, to)
	if err != nil {
		return nil, err
	}
	oldRules, err := st.RuleCountsBetween(ctx, prev, from)
	if err != nil {
		return nil, err
	}
	before := map[string]int64{}
	for _, rc := range oldRules {
		before[rc.RuleID] = rc.Count
	}
	for _, rc := range rules {
		if len(d.TopRules) < digestTopRules {
			d.TopRules = append(d.TopRules, digestRule{RuleID: rc.RuleID, Count: rc.Count, Previous: before[rc.RuleID]})
		}
		if _, seen := before[rc.RuleID]; !seen && len(d.NewRules) < digestNewRules {
			d.NewRules = append(d.NewRules, digestRule{RuleID: rc.RuleID, Count: rc.Count})
		}
	}

	domains, err := st.SenderDomains(ctx, from, to, []string{"quarantine", "reject"})
	if err != nil {
		return nil, err
	}
	for _, dc := range domains {
		// Sender-controlled: only real host names are shown and passed on.
		a, ok := summary.ValidDomain(dc.Domain)
		if !ok {
			continue
		}
		d.SenderDomains = append(d.SenderDomains, digestDomain{Domain: a, Count: dc.Count})
		if len(d.SenderDomains) == digestDomains {
			break
		}
	}

	aggs, err := st.PluginStats(ctx, from)
	if err != nil {
		return nil, err
	}
	if c := s.opts.Config; c != nil {
		for _, pc := range c.Plugins {
			a := aggs[pc.Name]
			if a == nil || !pc.IsEnabled() {
				continue
			}
			timeout := float64(pc.Timeout) / float64(time.Millisecond)
			slow := timeout > 0 && a.Runs > 0 && a.P95 >= slowShare*timeout
			if a.Errors == 0 && !slow {
				continue
			}
			d.Plugins = append(d.Plugins, digestPlugin{
				Plugin: pc.Name, Runs: a.Runs, Errors: a.Errors, P95Ms: a.P95, TimeoutMs: timeout, Slow: slow,
			})
		}
	}
	if s.opts.Feeds != nil {
		for _, f := range s.opts.Feeds.FeedStatus(r.Context()) {
			if f.LastError != "" {
				d.FeedsFailing = append(d.FeedsFailing, f.Name)
			}
		}
	}
	d.Hash = d.facts().Hash()
	return d, nil
}

// facts is what the model may see of the digest.
func (d *digest) facts() summary.Facts {
	f := summary.Facts{
		Window: d.Window, Total: d.Total, PreviousTotal: d.PreviousTotal,
		ByDisposition: d.ByDisposition, PreviousByDisposition: d.PreviousByDisposition, Held: d.Held,
		FeedsFailing: d.FeedsFailing,
	}
	for _, r := range d.TopRules {
		f.TopRules = append(f.TopRules, summary.RuleFact{ID: r.RuleID, Count: r.Count, Previous: r.Previous})
	}
	for _, r := range d.NewRules {
		f.NewRules = append(f.NewRules, r.RuleID)
	}
	for _, dc := range d.SenderDomains {
		f.SenderDomains = append(f.SenderDomains, summary.DomainFact{Domain: dc.Domain, Count: dc.Count})
	}
	for _, p := range d.Plugins {
		f.Plugins = append(f.Plugins, summary.PluginFact{Name: p.Plugin, Runs: p.Runs, Errors: p.Errors, P95Ms: p.P95Ms, TimeoutMs: p.TimeoutMs})
	}
	return f
}

func (s *server) summary(w http.ResponseWriter, r *http.Request) {
	win, _, ok := window(r)
	if !ok {
		writeError(w, http.StatusBadRequest, badSince)
		return
	}
	d, err := s.buildDigest(r.Context(), r, sinceParam(r), win)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, d)
}

func (s *server) rewriteSummary(w http.ResponseWriter, r *http.Request) {
	win, _, ok := window(r)
	if !ok {
		writeError(w, http.StatusBadRequest, badSince)
		return
	}
	if !s.opts.Summary.Enabled() {
		writeError(w, http.StatusNotFound, "no model is configured for the summary")
		return
	}
	d, err := s.buildDigest(r.Context(), r, sinceParam(r), win)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	res, err := s.opts.Summary.Rewrite(r.Context(), d.facts())
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) && r.Context().Err() != nil {
			writeError(w, http.StatusServiceUnavailable, "request timed out")
			return
		}
		// The cause may echo the request; log it, do not return it.
		s.log.Warn("api: summary model failed", "error", err)
		writeError(w, http.StatusBadGateway, "the model did not give a usable answer")
		return
	}
	writeJSON(w, http.StatusOK, rewriteAnswer{Text: res.Text, Model: res.Model, Hash: res.Hash, Generated: res.Generated, Cached: res.Cached})
}

// sinceParam is the window name as given, with the default.
func sinceParam(r *http.Request) string {
	if v := r.URL.Query().Get("since"); v != "" {
		return v
	}
	return "24h"
}
