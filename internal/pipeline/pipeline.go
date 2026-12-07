// Package pipeline runs the configured plugins over a message, applies what
// they return, and turns the score and the honoured actions into a verdict.
// The rules are in docs/architecture.md, "Pipeline rules".
package pipeline

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/expr-lang/expr/vm"

	"scalemail/internal/config"
	"scalemail/internal/core"
)

// Bounds on what plugins can add to one message. A misbehaving or remote
// plugin must not be able to exhaust memory or overflow the score.
const (
	MaxFindingScore    = 100  // one finding adds at most this much
	MaxArtifacts       = 5000 // per message
	MaxFindings        = 1000 // per message
	MaxAnnotations     = 1000 // per message
	MaxAnnotationKey   = 256  // bytes
	MaxAnnotationValue = 8192 // bytes, longer values are cut
)

const defaultTimeout = 2 * time.Second

// Skip reasons recorded in core.PluginRun.Skipped.
const (
	SkipWhen      = "when is false"
	SkipEarlyStop = "early stop"
	SkipTempFail  = "tempfail"
)

// Plugin is one configured plugin with its built or dialled implementation.
type Plugin struct {
	Config config.Plugin
	Plugin core.Plugin
}

type step struct {
	cfg    config.Plugin
	plugin core.Plugin
	phase  core.Phase
	when   *vm.Program
	remote bool
}

// Engine is safe for concurrent use: it keeps no per-message state.
type Engine struct {
	steps      []step
	thresholds config.Thresholds
	log        *slog.Logger
	org        func() *core.OrgContext
	traps      *trapMatcher
}

// SetOrgSource gives the engine the company context: f is called once per
// message and must be cheap and safe for concurrent use (an atomic load).
// Call it before the first Process.
func (e *Engine) SetOrgSource(f func() *core.OrgContext) { e.org = f }

// New prepares the engine. Disabled entries are left out. Every `when`
// expression is compiled here, so a bad one fails start-up.
func New(policy config.Policy, plugins []Plugin, log *slog.Logger) (*Engine, error) {
	if log == nil {
		log = slog.Default()
	}
	t := policy.Thresholds
	if t.Tag <= 0 || t.Tag > t.Quarantine || t.Quarantine > t.Reject {
		return nil, fmt.Errorf("pipeline: invalid thresholds %d, %d, %d", t.Tag, t.Quarantine, t.Reject)
	}
	e := &Engine{thresholds: t, log: log, traps: newTrapMatcher(policy.TrapRecipients)}
	var errs []error
	for _, p := range plugins {
		if !p.Config.IsEnabled() {
			continue
		}
		phase, ok := core.ParsePhase(p.Config.Phase)
		if !ok {
			errs = append(errs, fmt.Errorf("plugin %s: unknown phase %q", p.Config.Name, p.Config.Phase))
			continue
		}
		if p.Plugin == nil {
			errs = append(errs, fmt.Errorf("plugin %s: not loaded", p.Config.Name))
			continue
		}
		when, err := compileWhen(p.Config.When)
		if err != nil {
			errs = append(errs, fmt.Errorf("plugin %s: %w", p.Config.Name, err))
			continue
		}
		e.steps = append(e.steps, step{
			cfg:    p.Config,
			plugin: p.Plugin,
			phase:  phase,
			when:   when,
			remote: p.Config.Type == "grpc",
		})
	}
	if err := errors.Join(errs...); err != nil {
		return nil, fmt.Errorf("pipeline: %w", err)
	}
	// Stable: inside a phase the configuration order stays.
	slices.SortStableFunc(e.steps, func(a, b step) int { return cmp.Compare(a.phase, b.phase) })
	return e, nil
}

// Process runs the pipeline over m and returns the result with one run per
// enabled plugin, skipped ones included. It fills ID, ReceivedAt and
// Direction when they are empty. The caller decides what ctx means; to
// finish messages during shutdown it should not be the process context.
func (e *Engine) Process(ctx context.Context, m *core.Message) *core.Result {
	if m.ID == "" {
		m.ID = NewID()
	}
	if m.ReceivedAt.IsZero() {
		m.ReceivedAt = time.Now()
	}
	if m.Direction == core.DirectionUnspecified {
		m.Direction = DirectionOf(m.Envelope)
	}
	if m.Annotations == nil {
		m.Annotations = map[string]string{}
	}
	if e.traps != nil {
		m.Annotations = maps.Clone(m.Annotations)
		e.markTrap(m)
	}
	// One snapshot for the whole message: an edit in the console applies
	// from the next message on, never halfway through one.
	if m.Org == nil && e.org != nil {
		m.Org = e.org()
	}

	runs := make([]core.PluginRun, 0, len(e.steps))
	var stop, tempfail string
	for i, s := range e.steps {
		if stop == "" && i > 0 && s.phase != e.steps[i-1].phase && e.mustStop(m) {
			stop = SkipEarlyStop
		}
		run := core.PluginRun{Plugin: s.cfg.Name, Phase: s.phase}
		if stop != "" {
			run.Skipped = stop
			runs = append(runs, run)
			continue
		}

		run.Started = time.Now()
		ok, err := evalWhen(s.when, m)
		if err == nil && !ok {
			run.Skipped = SkipWhen
			runs = append(runs, run)
			continue
		}
		var d core.Delta
		if err != nil {
			err = fmt.Errorf("when: %w", err)
		} else {
			d, err = e.call(ctx, s, m)
		}
		run.Duration = time.Since(run.Started)
		if err != nil {
			run.Error = err.Error()
			e.log.Warn("plugin failed", "plugin", s.cfg.Name, "message", m.ID, "on_error", s.cfg.OnError, "error", err)
			if s.cfg.OnError == config.OnErrorTempFail {
				tempfail = s.cfg.Name
				stop = SkipTempFail
			}
			runs = append(runs, run)
			continue
		}
		e.apply(s, m, d, &run)
		runs = append(runs, run)
	}

	return &core.Result{Message: m, Verdict: e.verdict(m, tempfail), Runs: runs}
}

// DirectionOf: outbound if the SMTP client logged in, otherwise inbound.
func DirectionOf(env core.Envelope) core.Direction {
	if env.AuthUser != "" {
		return core.Outbound
	}
	return core.Inbound
}

func (e *Engine) mustStop(m *core.Message) bool {
	if m.Score >= e.thresholds.Reject {
		return true
	}
	for _, f := range m.Findings {
		if f.Action == core.ActionReject {
			return true
		}
	}
	return false
}

type callResult struct {
	d   core.Delta
	err error
}

// call runs one plugin with its timeout. The plugin runs in its own
// goroutine so that one ignoring ctx still cannot hold the message: after the
// timeout we move on and let it finish in the background. It gets a snapshot
// of the message; apply never writes into slices or maps a snapshot shares,
// so a straggler cannot race with later plugins.
func (e *Engine) call(ctx context.Context, s step, m *core.Message) (core.Delta, error) {
	timeout := s.cfg.Timeout
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	snap := snapshot(m)
	ch := make(chan callResult, 1)
	go func() {
		defer func() {
			if r := recover(); r != nil {
				ch <- callResult{err: fmt.Errorf("panic: %v", r)}
			}
		}()
		d, err := s.plugin.Process(ctx, snap)
		ch <- callResult{d, err}
	}()
	select {
	case r := <-ch:
		return r.d, r.err
	case <-ctx.Done():
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			return core.Delta{}, fmt.Errorf("timeout after %s", timeout)
		}
		return core.Delta{}, ctx.Err()
	}
}

func snapshot(m *core.Message) *core.Message {
	return &core.Message{
		ID:          m.ID,
		QueueID:     m.QueueID,
		ReceivedAt:  m.ReceivedAt,
		Direction:   m.Direction,
		Envelope:    m.Envelope,
		Raw:         m.Raw,
		Artifacts:   slices.Clip(m.Artifacts),
		Annotations: m.Annotations,
		Findings:    slices.Clip(m.Findings),
		Score:       m.Score,
		Org:         m.Org,
	}
}

// apply merges a delta into the message (rule 3 of the pipeline rules).
// Slices and maps are replaced, never written in place; see call.
func (e *Engine) apply(s step, m *core.Message, d core.Delta, run *core.PluginRun) {
	name := s.cfg.Name

	if len(d.Artifacts) > 0 {
		arts := slices.Clone(m.Artifacts)
		index := make(map[string]int, len(arts))
		for i, a := range arts {
			index[a.ID] = i
		}
		dropped := 0
		for _, a := range d.Artifacts {
			if a.Type < core.ArtifactUnspecified || a.Type > core.ArtifactText {
				a.Type = core.ArtifactUnspecified
			}
			if i, ok := index[a.ID]; ok && a.ID != "" {
				// The creator stays the source: Source says where an
				// artifact came from, not who touched it last.
				a.Source = arts[i].Source
				arts[i] = a
				continue
			}
			if len(arts) >= MaxArtifacts {
				dropped++
				continue
			}
			a.ID = fmt.Sprintf("a%d", len(arts)+1)
			a.Source = name
			index[a.ID] = len(arts)
			arts = append(arts, a)
		}
		if dropped > 0 {
			e.log.Warn("artifacts dropped", "plugin", name, "message", m.ID, "dropped", dropped)
		}
		m.Artifacts = arts
	}

	if len(d.Annotations) > 0 {
		ann := maps.Clone(m.Annotations)
		for k, v := range d.Annotations {
			if k == "" || len(k) > MaxAnnotationKey {
				continue
			}
			if (s.remote && builtinOnly(k)) || k == TrapAnnotation {
				continue
			}
			if _, exists := ann[k]; !exists && len(ann) >= MaxAnnotations {
				continue
			}
			if len(v) > MaxAnnotationValue {
				v = v[:MaxAnnotationValue]
			}
			ann[k] = v
		}
		m.Annotations = ann
	}

	total := 0
	if len(d.Findings) > 0 {
		findings := slices.Clip(m.Findings)
		for _, f := range d.Findings {
			if len(findings) >= MaxFindings {
				break
			}
			if f.Severity < core.SeverityUnspecified || f.Severity > core.SeverityCritical {
				f.Severity = core.SeverityUnspecified
			}
			f.Plugin = name
			f.Score = min(f.EffectiveScore(), MaxFindingScore)
			if !s.cfg.AllowBlocking || f.Action < core.ActionNone || f.Action > core.ActionReject {
				f.Action = core.ActionNone
			}
			total += f.Score
			findings = append(findings, f)
			run.Findings++
		}
		m.Findings = findings
	}
	if s.cfg.MaxScore > 0 && total > s.cfg.MaxScore {
		total = s.cfg.MaxScore
	}
	run.Score = total
	m.Score += total

	if len(d.Metrics) > 0 {
		run.Metrics = maps.Clone(d.Metrics)
	}
}

// HeaderAnnotationPrefix marks annotations the milter turns into headers.
const HeaderAnnotationPrefix = "header:"

func isHeaderAnnotation(k string) bool {
	return strings.HasPrefix(k, HeaderAnnotationPrefix)
}

// builtinOnly says whether only built-in plugins may set annotation k:
// headers, and the facts later stages rely on for trust (auth.* from the
// auth plugin, trust.* from the trust plugin). A remote plugin that sets
// auth.dmarc=pass must not make a sender trusted. blocklist.* names the
// blocklist entries the console links a message to. reports.discard makes
// the milter drop a delivered message. lang.* (heuristics) feeds the LLM
// gate: a remote plugin that set lang.covered=true could keep mail in an
// unknown language from the model. trap is the engine's own and no plugin
// may set it at all (see apply).
func builtinOnly(k string) bool {
	return isHeaderAnnotation(k) || strings.HasPrefix(k, "auth.") || strings.HasPrefix(k, "trust.") ||
		strings.HasPrefix(k, "blocklist.") || strings.HasPrefix(k, "reports.") || strings.HasPrefix(k, "lang.")
}

func (e *Engine) verdict(m *core.Message, tempfail string) core.Verdict {
	v := core.Verdict{Score: m.Score}
	if tempfail != "" {
		v.Disposition = core.TempFail
		v.Reason = "plugin " + tempfail + " failed"
		return v
	}
	t := e.thresholds
	switch {
	case m.Score >= t.Reject:
		v.Disposition, v.Reason = core.Reject, fmt.Sprintf("score >= reject (%d)", t.Reject)
	case m.Score >= t.Quarantine:
		v.Disposition, v.Reason = core.Quarantine, fmt.Sprintf("score >= quarantine (%d)", t.Quarantine)
	case m.Score >= t.Tag:
		v.Disposition, v.Reason = core.Tag, fmt.Sprintf("score >= tag (%d)", t.Tag)
	default:
		v.Disposition, v.Reason = core.Accept, fmt.Sprintf("score < tag (%d)", t.Tag)
	}
	// Findings carry an action only if their plugin may block (see apply).
	var strongest *core.Finding
	for i := range m.Findings {
		f := &m.Findings[i]
		if f.Action != core.ActionNone && (strongest == nil || f.Action > strongest.Action) {
			strongest = f
		}
	}
	if strongest != nil {
		d := core.Quarantine
		if strongest.Action == core.ActionReject {
			d = core.Reject
		}
		if d > v.Disposition {
			v.Disposition, v.Reason = d, strongest.RuleID
		}
	}
	return v
}
