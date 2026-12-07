// Package pagecheck is the remote plugin "pagecheck": it fetches the pages
// behind links in a message and judges them by static inspection (fake
// captchas that make the reader run a command, credential forms on foreign
// hosts, HTML smuggling, redirect chains) and, optionally, by a language
// model.
//
// It runs as its own process (cmd/plugin-pagecheck) because it is the one
// component that connects to servers chosen by attackers. Fetching has side
// effects: the sender sees a request from our address, and a page may show
// a scanner something else than a person. It is optional and off by default.
package pagecheck

import (
	"context"
	"log/slog"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"scalemail/internal/core"
	"scalemail/internal/plugins/llm"
)

const Version = "1.0.0"

// Plugin implements core.Plugin.
type Plugin struct {
	cfg     Config
	fetcher *Fetcher
	log     *slog.Logger
	pages   *lru[*outcome]
	answers *lru[llmResult]
	backend backend
	tag     string
	now     func() time.Time
	limit   *rateLimit
}

var _ core.Plugin = (*Plugin)(nil)

// New builds the plugin. resolver may be nil for the system resolver.
func New(cfg Config, resolver Resolver, log *slog.Logger) (*Plugin, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if log == nil {
		log = slog.Default()
	}
	f, err := newFetcher(cfg, resolver)
	if err != nil {
		return nil, err
	}
	if len(cfg.AllowPrivateCIDRs) > 0 {
		log.Warn("pagecheck: allow_private_cidrs is set: pages on these private networks can be fetched. This is for a lab only; never set it in production",
			"allow_private_cidrs", cfg.AllowPrivateCIDRs)
	}
	p := &Plugin{
		cfg:     cfg,
		fetcher: f,
		log:     log,
		pages:   newLRU[*outcome](cfg.CacheSize, cfg.CacheTTL),
		answers: newLRU[llmResult](cfg.LLM.CacheSize, cfg.LLM.CacheTTL),
		tag:     newTag(),
		now:     time.Now,
		limit:   newRateLimit(cfg.MaxFetchesPerMinute, time.Now),
	}
	if cfg.LLM.Enabled {
		switch cfg.LLM.Backend {
		case "fake":
			p.backend = fakeBackend{model: cfg.LLM.Model}
		case "openai":
			p.backend = llm.NewOpenAIBackend(llm.BackendConfig{
				Name: "pagecheck", Type: "openai", BaseURL: cfg.LLM.BaseURL, Model: cfg.LLM.Model,
				Timeout: cfg.LLM.Timeout, MaxTokens: cfg.LLM.MaxTokens,
			}, "", &http.Client{})
		}
	}
	return p, nil
}

func (p *Plugin) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        "pagecheck",
		Version:     Version,
		Description: "Fetches the pages behind links (GET only, no scripts run) and flags fake captchas, credential forms on foreign hosts, HTML smuggling and redirect chains",
		Rules:       ruleInfos,
	}
}

// outcome is what one URL gave, cached per URL and company context.
type outcome struct {
	fetched   bool
	finalHost string
	unknown   bool
	errText   string
	findings  []pageFinding
	input     pageInput // for the model, text already bounded
	injection []string
}

type llmResult struct {
	answer    llmAnswer
	model     string
	tokensIn  int
	tokensOut int
}

// metrics of one message, filled concurrently.
type runStats struct {
	mu                                    sync.Mutex
	fetched, failed, cacheHits, unknown   int
	rateLimited                           int
	llmCalls, llmCacheHits, tokIn, tokOut int
	llmLatency                            time.Duration
}

func (p *Plugin) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	start := p.now()
	l := newListed(m.Org, p.cfg.SkipDomains)
	targets, tokenSkips := selectWith(m, l, selectOpts{maxURLs: p.cfg.MaxURLs, perHost: p.cfg.MaxPerHost,
		skipUnsubscribe: p.cfg.SkipUnsubscribe, skipTokens: p.cfg.SkipTokenURLs})
	jc := judgeContext{listed: l, senderDomain: ownLoginSender(m)}
	revision := ""
	if m.Org != nil {
		revision = m.Org.Revision
	}

	outcomes := make([]*outcome, len(targets))
	st := &runStats{}
	bctx, cancel := context.WithTimeout(ctx, p.cfg.Budget)
	defer cancel() // the model step below runs inside the same budget
	var wg sync.WaitGroup
	for i, t := range targets {
		wg.Add(1)
		go func() {
			defer wg.Done()
			outcomes[i] = p.check(bctx, t, jc, revision, st)
		}()
	}
	wg.Wait()

	d := core.Delta{Annotations: map[string]string{}}
	best := map[string]*core.Finding{}
	var order []string
	add := func(pf pageFinding, ids []string) {
		f := best[pf.rule]
		if f == nil {
			f = &core.Finding{RuleID: pf.rule}
			best[pf.rule] = f
			order = append(order, pf.rule)
		}
		if pf.score > f.Score {
			f.Score, f.Title, f.Evidence = pf.score, pf.title, pf.evidence
		}
		for _, id := range ids {
			if len(f.ArtifactIDs) < 50 && !contains(f.ArtifactIDs, id) {
				f.ArtifactIDs = append(f.ArtifactIDs, id)
			}
		}
	}
	finalHost := ""
	for i, o := range outcomes {
		if o == nil || !o.fetched {
			continue
		}
		if finalHost == "" {
			finalHost = o.finalHost
		}
		for _, pf := range o.findings {
			add(pf, targets[i].ids)
		}
	}
	// The model, after the static rules, for pages with something to judge.
	if p.backend != nil {
		for i, o := range outcomes {
			if o == nil || !o.fetched || o.unknown {
				continue
			}
			if pf, ok := p.judgeWithModel(bctx, o, m.Org, st); ok {
				add(pf, targets[i].ids)
			}
		}
	}
	sort.Strings(order)
	for _, r := range order {
		f := *best[r]
		f.Severity = core.SeverityWarning
		if f.Score >= 5 {
			f.Severity = core.SeverityCritical
		}
		d.Findings = append(d.Findings, f)
	}
	d.Annotations["page.fetched"] = strconv.Itoa(st.fetched)
	if finalHost != "" {
		d.Annotations["page.final_host"] = finalHost
	}
	if st.unknown > 0 {
		d.Annotations["page.unknown"] = strconv.Itoa(st.unknown)
	}
	d.Metrics = map[string]float64{
		"urls":           float64(len(targets)),
		"fetched":        float64(st.fetched),
		"failed":         float64(st.failed),
		"cache_hits":     float64(st.cacheHits),
		"skipped_token":  float64(tokenSkips),
		"rate_limited":   float64(st.rateLimited),
		"unknown":        float64(st.unknown),
		"latency_ms":     float64(p.now().Sub(start).Milliseconds()),
		"llm_calls":      float64(st.llmCalls),
		"llm_cache_hits": float64(st.llmCacheHits),
		"tokens_in":      float64(st.tokIn),
		"tokens_out":     float64(st.tokOut),
		"cost_usd":       (float64(st.tokIn)*p.cfg.LLM.PriceInput + float64(st.tokOut)*p.cfg.LLM.PriceOutput) / 1e6,
		"llm_latency_ms": float64(st.llmLatency.Milliseconds()),
	}
	return d, nil
}

// check fetches and judges one URL, or takes the cached outcome.
func (p *Plugin) check(ctx context.Context, t target, jc judgeContext, revision string, st *runStats) *outcome {
	key := t.url + "\x00" + revision + "\x00" + jc.senderDomain
	if o, ok := p.pages.get(key); ok {
		st.mu.Lock()
		st.cacheHits++
		if o.fetched {
			st.fetched++
		}
		if o.unknown {
			st.unknown++
		}
		st.mu.Unlock()
		return o
	}
	if !p.limit.allow() {
		// Not cached: the page was not looked at.
		st.mu.Lock()
		st.rateLimited++
		st.mu.Unlock()
		return &outcome{errText: "rate limited"}
	}
	fctx, cancel := context.WithTimeout(ctx, p.cfg.FetchTimeout)
	defer cancel()
	r := p.fetcher.fetch(fctx, t.url, p.cfg.MaxBytes, pageTypes)
	o := &outcome{}
	if !r.OK() {
		if r.Err != nil {
			o.errText = r.Err.Error()
		} else {
			o.errText = "HTTP " + strconv.Itoa(r.Status)
		}
		st.mu.Lock()
		st.failed++
		st.mu.Unlock()
		p.log.Info("pagecheck: page not analysed", "host", t.host, "reason", clip(o.errText, 200))
		// A failure caused by our own deadline says nothing about the page;
		// only a real answer (error status, refused address) is cached.
		if fctx.Err() == nil {
			p.pages.put(key, o)
		}
		return o
	}
	base, _ := parseURL(r.FinalURL)
	pg := analyze(r.Body, base, r.ContentType)
	ext := ""
	if p.cfg.FetchScripts {
		ext = p.externalScripts(fctx, pg, base.Hostname())
	}
	v := judge(r, pg, ext, jc)
	o.fetched, o.finalHost, o.unknown, o.findings = true, base.Hostname(), v.unknown, v.findings
	if p.backend != nil {
		o.input = buildPageInput(r, pg, p.cfg.LLM.MaxTextChars)
		o.injection = checkInjection(pg.Title, pg.Text)
	}
	st.mu.Lock()
	st.fetched++
	if v.unknown {
		st.unknown++
	}
	st.mu.Unlock()
	p.pages.put(key, o)
	return o
}

// externalScripts fetches up to max_scripts scripts of the page from its
// own host, through the same checked fetcher.
func (p *Plugin) externalScripts(ctx context.Context, pg *Page, host string) string {
	var b strings.Builder
	n := 0
	for _, u := range pg.ScriptSrcs {
		if n >= p.cfg.MaxScripts {
			break
		}
		if !strings.EqualFold(u.Hostname(), host) {
			continue
		}
		n++
		r := p.fetcher.fetch(ctx, u.String(), p.cfg.MaxScriptBytes, scriptTypes)
		if r.OK() {
			b.Write(r.Body)
			b.WriteByte('\n')
		}
	}
	return b.String()
}

// judgeWithModel asks the model about one page unless its text addresses
// a model, which is a finding of its own.
func (p *Plugin) judgeWithModel(ctx context.Context, o *outcome, org *core.OrgContext, st *runStats) (pageFinding, bool) {
	if len(o.injection) > 0 {
		return pageFinding{RuleLLMInjection, scoreInjection, "Linked page has text addressed to an AI or a filter",
			o.finalHost + ": patterns " + strings.Join(o.injection, ", ") + "; not shown to the model"}, true
	}
	req, key, err := buildLLMRequest(o.input, factsOf(org), p.tag)
	if err != nil {
		return pageFinding{}, false
	}
	res, ok := p.answers.get(key)
	if ok {
		st.mu.Lock()
		st.llmCacheHits++
		st.mu.Unlock()
	} else {
		start := time.Now()
		c, err := p.backend.Complete(ctx, req)
		el := time.Since(start)
		st.mu.Lock()
		st.llmCalls++
		st.tokIn += c.TokensIn
		st.tokOut += c.TokensOut
		st.llmLatency += el
		st.mu.Unlock()
		if err != nil {
			p.log.Warn("pagecheck: model call failed", "host", o.finalHost, "error", err)
			return pageFinding{}, false
		}
		a, err := parseLLMAnswer(c.Content)
		if err != nil {
			p.log.Warn("pagecheck: model answer refused", "host", o.finalHost, "error", err)
			return pageFinding{}, false
		}
		res = llmResult{answer: a, model: p.backend.Model(), tokensIn: c.TokensIn, tokensOut: c.TokensOut}
		p.answers.put(key, res)
	}
	score := llmScore(res.answer, p.cfg.LLM.MaxScore)
	if score == 0 {
		return pageFinding{}, false
	}
	ev := o.finalHost + ": " + res.model + " says " + res.answer.Verdict + " (confidence " +
		strconv.FormatFloat(res.answer.Confidence, 'f', 2, 64) + ")"
	if res.answer.Brand != "" {
		ev += ", imitates " + res.answer.Brand
	}
	if res.answer.Reason != "" {
		ev += ": " + res.answer.Reason
	}
	return pageFinding{RuleLLMPhishing, score, "Language model judged a linked page to be phishing", ev}, true
}

// ownLoginSender returns the registrable From domain when the mail passed
// DMARC and no domain-age rule fired: a sign-in form on that domain is the
// sender's own. Empty otherwise.
func ownLoginSender(m *core.Message) string {
	if m.Annotations["auth.dmarc"] != "pass" {
		return ""
	}
	for _, f := range m.Findings {
		if strings.HasPrefix(f.RuleID, "DOMAIN-NEW-") {
			return ""
		}
	}
	for _, a := range m.Artifacts {
		if a.Type == core.ArtifactDomain && a.Location == "header.From" {
			if r, ok := registrable(a.Canonical()); ok {
				return r
			}
		}
	}
	return ""
}

func contains(s []string, v string) bool {
	for _, x := range s {
		if x == v {
			return true
		}
	}
	return false
}
