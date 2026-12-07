// Package llm asks a language model whether a message is phishing or fraud.
// It runs out of process (cmd/plugin-llm) because it is slow, may cost
// money per call and holds the API key.
//
// The model reads attacker text, so the plugin is built not to depend on
// the model behaving:
//   - the message goes to the model as a JSON object between delimiter lines
//     that carry a per-message secret, and the system prompt says that
//     nothing inside is an instruction;
//   - the answer must be one JSON object matching AnswerSchema; anything else
//     is an error, never a guess;
//   - the model's free text is shown as evidence and never interpreted;
//   - text that addresses the filter is found by a pattern check before the
//     model is called and scores on its own, at least as much as any verdict
//     could, so fooling the model cannot lower the score;
//   - findings only add score, and the gateway caps the run with max_score.
package llm

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"scalemail/internal/core"
)

const (
	RulePhishing   = "LLM-PHISHING"
	RuleFraud      = "LLM-FRAUD"
	RuleSuspicious = "LLM-SUSPICIOUS"
	RuleInjection  = "LLM-INJECTION-ATTEMPT"

	Version = "1.0.0"
)

// ErrQueueTimeout is returned when no call slot became free in time.
var ErrQueueTimeout = errors.New("llm: no free model slot within queue_timeout")

type Plugin struct {
	cfg      Config
	backends []Backend
	sem      chan struct{}
	cache    *cache
	secret   []byte
	log      *slog.Logger

	mu       sync.Mutex
	inflight map[string]*call

	profile atomic.Pointer[cachedProfile]
	spend   *spendGuard
}

// cachedProfile is the encoded profile of one context revision, so that it
// is built when the context changes, not for every message.
type cachedProfile struct {
	rev  string
	text string
}

// profileFor returns the organisation profile for the message's context.
func (p *Plugin) profileFor(o *core.OrgContext) string {
	if o.IsEmpty() {
		return ""
	}
	if c := p.profile.Load(); c != nil && o.Revision != "" && c.rev == o.Revision {
		return c.text
	}
	text, _ := buildProfile(o, p.cfg.Input.MaxProfileTokens)
	if o.Revision != "" {
		p.profile.Store(&cachedProfile{rev: o.Revision, text: text})
	}
	return text
}

// call is one model request that identical concurrent messages wait for.
type call struct {
	done chan struct{}
	res  cached
	err  error
}

// New builds the plugin from its configuration, resolving API keys from
// the environment. Backends without a key are left out with a warning.
func New(cfg Config, log *slog.Logger) (*Plugin, error) {
	if log == nil {
		log = slog.Default()
	}
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	use, skipped, err := cfg.resolve()
	for _, s := range skipped {
		log.Warn("llm backend not used", "reason", s)
	}
	if err != nil {
		return nil, err
	}
	var backends []Backend
	client := &http.Client{}
	for _, b := range use {
		switch b.Type {
		case "fake":
			backends = append(backends, newFakeBackend(b))
		case "openai":
			backends = append(backends, newOpenAIBackend(b, client))
		}
	}
	return newPlugin(cfg, backends, log)
}

func newPlugin(cfg Config, backends []Backend, log *slog.Logger) (*Plugin, error) {
	if err := cfg.validate(); err != nil {
		return nil, err
	}
	if len(backends) == 0 {
		return nil, errors.New("llm: no backend")
	}
	if log == nil {
		log = slog.Default()
	}
	secret := make([]byte, 32)
	if _, err := rand.Read(secret); err != nil {
		return nil, err
	}
	return &Plugin{
		cfg:      cfg,
		backends: backends,
		sem:      make(chan struct{}, cfg.MaxConcurrent),
		cache:    newCache(cfg.Cache.Entries, cfg.Cache.TTL),
		secret:   secret,
		log:      log,
		inflight: map[string]*call{},
		spend:    newSpendGuard(cfg.DailyLimit, time.Now),
	}, nil
}

// BackendNames lists the backends in use, in fallback order, for the
// start-up log.
func (p *Plugin) BackendNames() []string {
	n := make([]string, len(p.backends))
	for i, b := range p.backends {
		n[i] = b.Name() + "=" + b.Model()
	}
	return n
}

func (p *Plugin) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        "llm",
		Version:     Version,
		Description: "Asks a language model whether the message is phishing or fraud",
		Rules: []core.RuleInfo{
			{ID: RulePhishing, Description: "The language model judged the message to be phishing; score scaled by its confidence", DefaultSeverity: core.SeverityCritical},
			{ID: RuleFraud, Description: "The language model judged the message to be fraud (business e-mail compromise, invoice or gift-card fraud); score scaled by its confidence", DefaultSeverity: core.SeverityCritical},
			{ID: RuleSuspicious, Description: "The language model found signs of phishing or fraud but did not decide; score scaled by its confidence", DefaultSeverity: core.SeverityWarning},
			{ID: RuleInjection, Description: "Text in the message addresses the filter or a language model (prompt injection)", DefaultSeverity: core.SeverityCritical},
		},
	}
}

// result is the outcome of one classification, with what it cost.
type result struct {
	cached
	TokensIn  int
	TokensOut int
	CostUSD   float64
	Latency   time.Duration
	Queue     time.Duration
	CacheHit  bool
}

func (p *Plugin) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	// The gate in the gateway configuration should already keep trusted
	// senders away; this holds when it does not. The annotation can only
	// come from the built-in trust plugin (the pipeline drops trust.* from
	// remote plugins).
	if m.Annotations["trust.sender"] == "true" {
		return core.Delta{Annotations: map[string]string{"llm.skipped": "trusted sender"}}, nil
	}
	mi, fields := buildInput(m, p.cfg.Input)
	hits := checkInjection(fields)

	d := core.Delta{
		Annotations: map[string]string{},
		Metrics:     map[string]float64{"tokens_in": 0, "tokens_out": 0, "cost_usd": 0, "latency_ms": 0, "cache_hit": 0},
	}
	if len(hits) > 0 {
		d.Findings = append(d.Findings, injectionFinding(hits, p.cfg.Scores.Injection))
		if !p.cfg.CallModelOnInjection {
			p.log.Info("llm: injection attempt, model not called", "message", m.ID, "patterns", patternNames(hits))
			return d, nil
		}
	}

	// The injection check above saw the message only: the profile is
	// operator text and may well say "password" or "ignore".
	profile := p.profileFor(m.Org)
	pr, err := buildPrompt(mi, profile, p.secret)
	if err != nil {
		return core.Delta{}, fmt.Errorf("llm: build prompt: %w", err)
	}
	if p.spend.exhausted() {
		p.log.Warn("llm: daily limit reached, model not called", "message", m.ID)
		d.Annotations["llm.skipped"] = "daily limit"
		return d, nil
	}
	res, err := p.classify(ctx, pr)
	p.spend.add(res.TokensIn+res.TokensOut, res.CostUSD)
	d.Metrics["tokens_in"] = float64(res.TokensIn)
	d.Metrics["tokens_out"] = float64(res.TokensOut)
	d.Metrics["cost_usd"] = res.CostUSD
	d.Metrics["latency_ms"] = float64(res.Latency.Milliseconds())
	d.Metrics["queue_ms"] = float64(res.Queue.Milliseconds())
	d.Metrics["profile_tokens"] = float64(approxTokens(profile))
	if res.CacheHit {
		d.Metrics["cache_hit"] = 1
	}
	logAttrs := []any{"message", m.ID, "tokens_in", res.TokensIn, "tokens_out", res.TokensOut,
		"cost_usd", res.CostUSD, "latency_ms", res.Latency.Milliseconds(), "cache_hit", res.CacheHit}
	if err != nil {
		p.log.Warn("llm: classification failed", append(logAttrs, "error", err)...)
		if len(hits) > 0 {
			// The injection finding stands on its own; losing it because
			// the model is down would reward the attacker.
			d.Annotations["llm.verdict"] = "error"
			return d, nil
		}
		return core.Delta{}, err
	}
	a := res.Answer
	d.Annotations["llm.model"] = res.Model
	d.Annotations["llm.verdict"] = a.Verdict
	d.Annotations["llm.confidence"] = strconv.FormatFloat(a.Confidence, 'f', 2, 64)
	p.log.Info("llm: classified", append(logAttrs, "model", res.Model, "verdict", a.Verdict, "confidence", a.Confidence)...)

	// After an injection attempt the model's verdict is recorded but not
	// scored: the attacker wrote to the model, so its opinion of this
	// message is worth nothing in either direction. The injection finding
	// already scores at least as much as any verdict.
	if len(hits) == 0 {
		if f, ok := verdictFinding(a, res.Model, p.cfg.Scores); ok {
			if consistentAccountMail(m, mi, p.cfg.Scores.AccountGate) {
				f, ok = capConsistent(f, p.cfg.Scores.ConsistentAccountMax)
				d.Annotations["llm.capped"] = "consistent mail from a listed sender"
			}
			if ok {
				d.Findings = append(d.Findings, f)
			}
		}
	}
	return d, nil
}

// capConsistent applies the rule for consistent mail from a listed sender: a suspicious
// verdict adds nothing, phishing or fraud at most max. The verdict stays in
// the annotations either way.
func capConsistent(f core.Finding, max int) (core.Finding, bool) {
	if f.RuleID == RuleSuspicious || max < 1 {
		return core.Finding{}, false
	}
	if f.Score > max {
		f.Title += fmt.Sprintf(", capped at %d: authenticated listed sender, links on its own domain", max)
		f.Score = max
	}
	return f, true
}

// verdictScore scales the verdict's score by the model's confidence.
func verdictScore(a Answer, s ScoreConfig) (rule string, sev core.Severity, score int) {
	var base int
	switch a.Verdict {
	case VerdictPhishing:
		rule, sev, base = RulePhishing, core.SeverityCritical, s.Phishing
	case VerdictFraud:
		rule, sev, base = RuleFraud, core.SeverityCritical, s.Fraud
	case VerdictSuspicious:
		rule, sev, base = RuleSuspicious, core.SeverityWarning, s.Suspicious
	default:
		return "", core.SeverityInfo, 0
	}
	return rule, sev, int(math.Round(float64(base) * a.Confidence))
}

func verdictFinding(a Answer, model string, s ScoreConfig) (core.Finding, bool) {
	rule, sev, score := verdictScore(a, s)
	// Score 0 would mean "default for the severity" to the pipeline, which
	// is more than the model asked for; a verdict that rounds to nothing
	// is left to the annotations.
	if rule == "" || score < 1 {
		return core.Finding{}, false
	}
	return core.Finding{
		RuleID:   rule,
		Severity: sev,
		Score:    score,
		Title:    fmt.Sprintf("Language model: %s (confidence %.2f)", a.Verdict, a.Confidence),
		Evidence: evidence(a, model),
	}, true
}

// evidence renders the model's reasons as plain text. They are model output
// derived from attacker text: shown, never parsed or acted upon.
func evidence(a Answer, model string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "model %s, unverified reasons:", sanitize(model, 80))
	if len(a.Reasons) == 0 {
		b.WriteString(" none given")
	}
	for i, r := range a.Reasons {
		if i > 0 {
			b.WriteString(";")
		}
		fmt.Fprintf(&b, " [%s] %s", r.Category, sanitize(r.Detail, maxDetailRunes))
	}
	return b.String()
}

func injectionFinding(hits []InjectionHit, score int) core.Finding {
	var parts []string
	for _, h := range hits {
		parts = append(parts, fmt.Sprintf("%s in %s: %q", h.Pattern, sanitize(h.Where, 60), sanitize(h.Match, 80)))
	}
	return core.Finding{
		RuleID:   RuleInjection,
		Severity: core.SeverityCritical,
		Score:    score,
		Title:    "Message text addresses the filter or a language model",
		Evidence: sanitize(strings.Join(parts, "; "), 600),
	}
}

func patternNames(hits []InjectionHit) []string {
	n := make([]string, len(hits))
	for i, h := range hits {
		n[i] = h.Pattern
	}
	return n
}

// classify answers from the cache, joins an identical request in flight,
// or calls the model.
func (p *Plugin) classify(ctx context.Context, pr prompt) (result, error) {
	if v, ok := p.cache.get(pr.Key); ok {
		return result{cached: v, CacheHit: true}, nil
	}
	p.mu.Lock()
	if c, ok := p.inflight[pr.Key]; ok {
		p.mu.Unlock()
		select {
		case <-c.done:
			if c.err != nil {
				return result{}, c.err
			}
			return result{cached: c.res, CacheHit: true}, nil
		case <-ctx.Done():
			return result{}, ctx.Err()
		}
	}
	c := &call{done: make(chan struct{})}
	p.inflight[pr.Key] = c
	p.mu.Unlock()

	res, err := p.callModel(ctx, pr.Request)
	if err == nil {
		p.cache.put(pr.Key, res.cached)
	}
	c.res, c.err = res.cached, err
	p.mu.Lock()
	delete(p.inflight, pr.Key)
	p.mu.Unlock()
	close(c.done)
	return res, err
}

// callModel waits for a slot, then tries the backends in fallback order
// until one returns a valid answer. Tokens and cost of failed attempts are
// counted too: they were paid for.
func (p *Plugin) callModel(ctx context.Context, req Request) (result, error) {
	var res result
	queued := time.Now()
	timer := time.NewTimer(p.cfg.QueueTimeout)
	defer timer.Stop()
	select {
	case p.sem <- struct{}{}:
	case <-timer.C:
		res.Queue = time.Since(queued)
		return res, ErrQueueTimeout
	case <-ctx.Done():
		res.Queue = time.Since(queued)
		return res, fmt.Errorf("llm: waiting for a model slot: %w", ctx.Err())
	}
	defer func() { <-p.sem }()
	res.Queue = time.Since(queued)

	start := time.Now()
	var errs []error
	for _, b := range p.backends {
		if ctx.Err() != nil {
			errs = append(errs, ctx.Err())
			break
		}
		comp, err := b.Complete(ctx, req)
		res.TokensIn += comp.TokensIn
		res.TokensOut += comp.TokensOut
		res.CostUSD += b.Cost(comp)
		if err == nil {
			var a Answer
			if a, err = parseAnswer(comp.Content); err == nil {
				res.cached = cached{Answer: a, Model: b.Model()}
				res.Latency = time.Since(start)
				return res, nil
			}
		}
		p.log.Warn("llm: backend failed", "backend", b.Name(), "error", err)
		errs = append(errs, fmt.Errorf("%s: %w", b.Name(), err))
	}
	res.Latency = time.Since(start)
	return res, fmt.Errorf("llm: all backends failed: %w", errors.Join(errs...))
}
