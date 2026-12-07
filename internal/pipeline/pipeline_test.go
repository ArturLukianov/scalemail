package pipeline

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"scalemail/internal/config"
	"scalemail/internal/core"
)

// fake is a plugin whose behaviour each test sets.
type fake struct {
	delta core.Delta
	err   error
	sleep time.Duration // ignores ctx while sleeping when ignoreCtx
	// ignoreCtx makes the plugin block past its timeout regardless of ctx.
	ignoreCtx bool
	fn        func(m *core.Message) core.Delta
	trace     *[]string
	name      string
}

func (f *fake) Info() core.PluginInfo { return core.PluginInfo{Name: f.name} }

func (f *fake) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	if f.trace != nil {
		*f.trace = append(*f.trace, f.name)
	}
	if f.sleep > 0 {
		if f.ignoreCtx {
			time.Sleep(f.sleep)
		} else {
			select {
			case <-time.After(f.sleep):
			case <-ctx.Done():
				return core.Delta{}, ctx.Err()
			}
		}
	}
	if f.fn != nil {
		return f.fn(m), f.err
	}
	return f.delta, f.err
}

var policy = config.Policy{Thresholds: config.Thresholds{Tag: 5, Quarantine: 10, Reject: 20}}

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func entry(name, phase string, p core.Plugin, mod ...func(*config.Plugin)) Plugin {
	c := config.Plugin{Name: name, Type: "builtin", Builtin: name, Phase: phase,
		Timeout: time.Second, OnError: config.OnErrorIgnore}
	for _, f := range mod {
		f(&c)
	}
	return Plugin{Config: c, Plugin: p}
}

func scoring(score int, action core.Action) *fake {
	return &fake{delta: core.Delta{Findings: []core.Finding{{RuleID: "HEUR-TEST", Severity: core.SeverityWarning, Score: score, Action: action}}}}
}

func mustEngine(t *testing.T, plugins ...Plugin) *Engine {
	t.Helper()
	e, err := New(policy, plugins, quiet())
	if err != nil {
		t.Fatal(err)
	}
	return e
}

func runOf(t *testing.T, r *core.Result, name string) core.PluginRun {
	t.Helper()
	for _, run := range r.Runs {
		if run.Plugin == name {
			return run
		}
	}
	t.Fatalf("no run for %s in %+v", name, r.Runs)
	return core.PluginRun{}
}

func TestOrder(t *testing.T) {
	var trace []string
	mk := func(n string) *fake { return &fake{name: n, trace: &trace} }
	e := mustEngine(t,
		entry("llm", "expensive", mk("llm")),
		entry("heur", "cheap", mk("heur")),
		entry("mime", "extract", mk("mime")),
		entry("urls", "extract", mk("urls")),
		entry("auth", "network", mk("auth")),
		entry("idn", "normalize", mk("idn")),
		entry("off", "extract", mk("off"), func(c *config.Plugin) { f := false; c.Enabled = &f }),
	)
	r := e.Process(context.Background(), &core.Message{})
	want := "mime urls idn heur auth llm"
	if got := strings.Join(trace, " "); got != want {
		t.Errorf("order %q, want %q", got, want)
	}
	var names []string
	for _, run := range r.Runs {
		names = append(names, run.Plugin)
	}
	if got := strings.Join(names, " "); got != want {
		t.Errorf("runs %q, want %q (disabled plugins are not listed)", got, want)
	}
}

func TestWhen(t *testing.T) {
	tests := []struct {
		when string
		run  bool
	}{
		{"", true},
		{"score >= 3", true},
		{"score >= 4", false},
		{`direction == "inbound"`, true},
		{"authenticated", false},
		{`annotations["auth.spf"] == "fail"`, true},
		{`has("url")`, true},
		{`has("qr")`, false},
		{`fired("HEUR-TEST")`, true},
		{`fired("IOC-URL")`, false},
		// A missing key reads as "", so a gate can test for an annotation
		// either way (the lab's LLM gate, see lab/gateway.yaml).
		{`annotations["topic.account"] != ""`, false},
		{`annotations["topic.account"] == ""`, true},
		{`"auth.spf" in annotations`, true},
		{`(score >= 4 || "auth.spf" in annotations) && score < 20 && annotations["trust.sender"] != "true"`, true},
		{`(score >= 4 || annotations["topic.account"] != "") && score < 20`, false},
	}
	for _, tt := range tests {
		t.Run(tt.when, func(t *testing.T) {
			first := &fake{delta: core.Delta{
				Artifacts:   []core.Artifact{{Type: core.ArtifactURL, Value: "http://x.test/"}},
				Annotations: map[string]string{"auth.spf": "fail"},
				Findings:    []core.Finding{{RuleID: "HEUR-TEST", Severity: core.SeverityWarning}},
			}}
			e := mustEngine(t,
				entry("first", "extract", first),
				entry("second", "cheap", &fake{}, func(c *config.Plugin) { c.When = tt.when }),
			)
			r := e.Process(context.Background(), &core.Message{})
			run := runOf(t, r, "second")
			if ran := run.Skipped == ""; ran != tt.run {
				t.Errorf("ran = %v, want %v (skipped %q, error %q)", ran, tt.run, run.Skipped, run.Error)
			}
			if !tt.run && run.Skipped != SkipWhen {
				t.Errorf("skipped = %q, want %q", run.Skipped, SkipWhen)
			}
		})
	}
}

func TestWhenCompileErrorFailsStartup(t *testing.T) {
	for _, when := range []string{"score >=", "scor > 3", `score + "x"`, "score"} {
		_, err := New(policy, []Plugin{entry("p", "cheap", &fake{}, func(c *config.Plugin) { c.When = when })}, quiet())
		if err == nil {
			t.Errorf("when %q: no error", when)
		}
	}
}

func TestTimeoutAndOnError(t *testing.T) {
	tests := []struct {
		name    string
		plugin  *fake
		onError config.OnError
		want    core.Disposition
	}{
		{"error ignored", &fake{err: errors.New("boom")}, config.OnErrorIgnore, core.Accept},
		{"error tempfail", &fake{err: errors.New("boom")}, config.OnErrorTempFail, core.TempFail},
		{"timeout ignored", &fake{sleep: 5 * time.Second}, config.OnErrorIgnore, core.Accept},
		{"timeout tempfail", &fake{sleep: 5 * time.Second}, config.OnErrorTempFail, core.TempFail},
		{"plugin ignoring ctx", &fake{sleep: 2 * time.Second, ignoreCtx: true}, config.OnErrorTempFail, core.TempFail},
		{"panic", &fake{fn: func(*core.Message) core.Delta { panic("bad") }}, config.OnErrorTempFail, core.TempFail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := mustEngine(t,
				entry("bad", "cheap", tt.plugin, func(c *config.Plugin) {
					c.OnError = tt.onError
					c.Timeout = 50 * time.Millisecond
				}),
				entry("later", "network", scoring(3, core.ActionNone)),
			)
			start := time.Now()
			r := e.Process(context.Background(), &core.Message{})
			if d := time.Since(start); d > time.Second {
				t.Errorf("took %s, timeout not enforced", d)
			}
			if r.Verdict.Disposition != tt.want {
				t.Errorf("disposition %s, want %s", r.Verdict.Disposition, tt.want)
			}
			if bad := runOf(t, r, "bad"); bad.Error == "" {
				t.Error("error not recorded")
			}
			later := runOf(t, r, "later")
			if tt.want == core.TempFail && later.Skipped != SkipTempFail {
				t.Errorf("later plugin: skipped %q, want %q", later.Skipped, SkipTempFail)
			}
			if tt.want != core.TempFail && (later.Skipped != "" || r.Message.Score != 3) {
				t.Errorf("later plugin did not run after ignored error: %+v, score %d", later, r.Message.Score)
			}
		})
	}
}

func TestScores(t *testing.T) {
	tests := []struct {
		name     string
		findings []core.Finding
		maxScore int
		want     int
	}{
		{"default for severity", []core.Finding{{Severity: core.SeverityNotice}, {Severity: core.SeverityCritical}}, 0, 7},
		{"info never scores", []core.Finding{{Severity: core.SeverityInfo, Score: 9}}, 0, 0},
		{"negative is zero", []core.Finding{{Severity: core.SeverityWarning, Score: -50}, {Severity: core.SeverityWarning, Score: 2}}, 0, 2},
		{"oversized is clamped", []core.Finding{{Severity: core.SeverityCritical, Score: 1 << 40}}, 0, MaxFindingScore},
		{"max_score caps the run", []core.Finding{{Severity: core.SeverityCritical, Score: 8}, {Severity: core.SeverityCritical, Score: 8}}, 10, 10},
		{"max_score above total", []core.Finding{{Severity: core.SeverityCritical, Score: 4}}, 10, 4},
		{"bad severity from remote", []core.Finding{{Severity: core.Severity(42)}}, 0, 0},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := mustEngine(t, entry("p", "cheap", &fake{delta: core.Delta{Findings: tt.findings}},
				func(c *config.Plugin) { c.MaxScore = tt.maxScore }))
			r := e.Process(context.Background(), &core.Message{})
			if r.Message.Score != tt.want || r.Verdict.Score != tt.want || r.Runs[0].Score != tt.want {
				t.Errorf("score %d / verdict %d / run %d, want %d", r.Message.Score, r.Verdict.Score, r.Runs[0].Score, tt.want)
			}
			for _, f := range r.Message.Findings {
				if f.Score < 0 || f.Score > MaxFindingScore || f.Plugin != "p" {
					t.Errorf("finding not sanitised: %+v", f)
				}
			}
		})
	}
}

func TestDisposition(t *testing.T) {
	tests := []struct {
		score int
		want  core.Disposition
	}{{0, core.Accept}, {4, core.Accept}, {5, core.Tag}, {9, core.Tag}, {10, core.Quarantine}, {19, core.Quarantine}, {20, core.Reject}, {99, core.Reject}}
	for _, tt := range tests {
		e := mustEngine(t, entry("p", "cheap", scoring(tt.score, core.ActionNone)))
		if got := e.Process(context.Background(), &core.Message{}).Verdict.Disposition; got != tt.want {
			t.Errorf("score %d: %s, want %s", tt.score, got, tt.want)
		}
	}
}

func TestBlocking(t *testing.T) {
	tests := []struct {
		name   string
		action core.Action
		allow  bool
		want   core.Disposition
		reason string
	}{
		{"quarantine allowed", core.ActionQuarantine, true, core.Quarantine, "HEUR-TEST"},
		{"reject allowed", core.ActionReject, true, core.Reject, "HEUR-TEST"},
		{"quarantine not allowed", core.ActionQuarantine, false, core.Accept, ""},
		{"reject not allowed", core.ActionReject, false, core.Accept, ""},
		{"garbage action", core.Action(7), true, core.Accept, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			e := mustEngine(t, entry("p", "cheap", scoring(1, tt.action), func(c *config.Plugin) { c.AllowBlocking = tt.allow }))
			r := e.Process(context.Background(), &core.Message{})
			if r.Verdict.Disposition != tt.want {
				t.Errorf("disposition %s, want %s", r.Verdict.Disposition, tt.want)
			}
			if tt.reason != "" && r.Verdict.Reason != tt.reason {
				t.Errorf("reason %q, want %q", r.Verdict.Reason, tt.reason)
			}
			if !tt.allow && r.Message.Findings[0].Action != core.ActionNone {
				t.Error("action kept without allow_blocking")
			}
		})
	}
}

func TestActionDoesNotLowerScoreVerdict(t *testing.T) {
	e := mustEngine(t, entry("p", "cheap", scoring(25, core.ActionQuarantine), func(c *config.Plugin) { c.AllowBlocking = true }))
	if got := e.Process(context.Background(), &core.Message{}).Verdict.Disposition; got != core.Reject {
		t.Errorf("got %s, want reject", got)
	}
}

func TestEarlyStop(t *testing.T) {
	tests := []struct {
		name   string
		first  *fake
		allow  bool
		stops  bool
		sameOK bool // a plugin in the same phase still runs
	}{
		{"score reaches reject", scoring(20, core.ActionNone), false, true, true},
		{"finding demands reject", scoring(1, core.ActionReject), true, true, true},
		{"reject action not honoured", scoring(1, core.ActionReject), false, false, true},
		{"quarantine does not stop", scoring(15, core.ActionQuarantine), true, false, true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var trace []string
			e := mustEngine(t,
				entry("first", "cheap", tt.first, func(c *config.Plugin) { c.AllowBlocking = tt.allow }),
				entry("sibling", "cheap", &fake{name: "sibling", trace: &trace}),
				entry("net", "network", &fake{name: "net", trace: &trace}),
				entry("llm", "expensive", &fake{name: "llm", trace: &trace}),
			)
			r := e.Process(context.Background(), &core.Message{})
			if runOf(t, r, "sibling").Skipped != "" {
				t.Error("plugin in the same phase was skipped")
			}
			for _, n := range []string{"net", "llm"} {
				run := runOf(t, r, n)
				if stopped := run.Skipped == SkipEarlyStop; stopped != tt.stops {
					t.Errorf("%s: skipped %q, want stop=%v", n, run.Skipped, tt.stops)
				}
			}
			if len(r.Runs) != 4 {
				t.Errorf("%d runs, want 4", len(r.Runs))
			}
		})
	}
}

func TestRemoteHeaderAnnotationsDropped(t *testing.T) {
	d := core.Delta{Annotations: map[string]string{
		"header:Authentication-Results": "mx; spf=pass",
		"llm.verdict":                   "phish",
		"auth.dmarc":                    "pass",
		"trust.sender":                  "true",
		"lang.covered":                  "true",
	}}
	e := mustEngine(t,
		entry("local", "cheap", &fake{delta: core.Delta{Annotations: map[string]string{"header:X-Local": "1"}}}),
		entry("remote", "expensive", &fake{delta: d}, func(c *config.Plugin) { c.Type, c.Address = "grpc", "x:1" }),
	)
	r := e.Process(context.Background(), &core.Message{})
	a := r.Message.Annotations
	if _, ok := a["header:Authentication-Results"]; ok {
		t.Error("header annotation from remote plugin kept")
	}
	if a["auth.dmarc"] != "" || a["trust.sender"] != "" || a["lang.covered"] != "" {
		t.Error("auth, trust or lang annotation from remote plugin kept")
	}
	if a["llm.verdict"] != "phish" {
		t.Error("ordinary annotation from remote plugin dropped")
	}
	if a["header:X-Local"] != "1" {
		t.Error("header annotation from built-in plugin dropped")
	}
}

func TestArtifacts(t *testing.T) {
	first := &fake{delta: core.Delta{Artifacts: []core.Artifact{
		{Type: core.ArtifactURL, Value: "http://A.test/"},
		{Type: core.ArtifactDomain, Value: "A.test", ID: "bogus"},
	}}}
	second := &fake{fn: func(m *core.Message) core.Delta {
		a := m.Artifacts[1]
		a.Normalized = "a.test"
		return core.Delta{Artifacts: []core.Artifact{a, {Type: core.ArtifactIP, Value: "10.0.0.1"}}}
	}}
	e := mustEngine(t, entry("x", "extract", first), entry("n", "normalize", second))
	r := e.Process(context.Background(), &core.Message{})
	got := r.Message.Artifacts
	if len(got) != 3 {
		t.Fatalf("%d artifacts: %+v", len(got), got)
	}
	want := []struct{ id, source, canonical string }{{"a1", "x", "http://A.test/"}, {"a2", "x", "a.test"}, {"a3", "n", "10.0.0.1"}}
	for i, w := range want {
		if got[i].ID != w.id || got[i].Source != w.source || got[i].Canonical() != w.canonical {
			t.Errorf("artifact %d = %+v, want %+v", i, got[i], w)
		}
	}
}

// A plugin that times out keeps running in the background with its snapshot
// while later plugins change the message. Run with -race.
func TestStragglerDoesNotRace(t *testing.T) {
	var wg sync.WaitGroup
	wg.Add(1)
	slow := &fake{ignoreCtx: true, sleep: 30 * time.Millisecond, fn: func(m *core.Message) core.Delta {
		defer wg.Done()
		for range 100 {
			_ = len(m.Artifacts)
			_ = m.Annotations["k"]
			_ = len(m.Findings)
		}
		return core.Delta{}
	}}
	busy := &fake{delta: core.Delta{
		Artifacts:   []core.Artifact{{Type: core.ArtifactURL, Value: "u"}},
		Annotations: map[string]string{"k": "v"},
		Findings:    []core.Finding{{Severity: core.SeverityNotice}},
	}}
	e := mustEngine(t,
		entry("slow", "extract", slow, func(c *config.Plugin) { c.Timeout = time.Millisecond }),
		entry("b1", "cheap", busy), entry("b2", "cheap", busy), entry("b3", "network", busy),
	)
	e.Process(context.Background(), &core.Message{Annotations: map[string]string{"k": "0"}})
	wg.Wait()
}

func TestDirectionAndID(t *testing.T) {
	e := mustEngine(t)
	in := e.Process(context.Background(), &core.Message{})
	out := e.Process(context.Background(), &core.Message{Envelope: core.Envelope{AuthUser: "alice@corp.test"}})
	if in.Message.Direction != core.Inbound || out.Message.Direction != core.Outbound {
		t.Errorf("directions %s, %s", in.Message.Direction, out.Message.Direction)
	}
	if len(in.Message.ID) != 26 || in.Message.ID >= out.Message.ID {
		t.Errorf("IDs %q, %q are not sortable ULIDs", in.Message.ID, out.Message.ID)
	}
}

// A delta returned together with an error is discarded completely.
func TestDeltaWithErrorDiscarded(t *testing.T) {
	bad := &fake{err: errors.New("half done"), delta: core.Delta{
		Artifacts:   []core.Artifact{{Type: core.ArtifactURL, Value: "http://x.test/"}},
		Annotations: map[string]string{"auth.spf": "pass", "header:X-Bad": "1"},
		Findings:    []core.Finding{{RuleID: "HEUR-TEST", Severity: core.SeverityCritical, Score: 50, Action: core.ActionReject}},
		Metrics:     map[string]float64{"latency_ms": 5},
	}}
	e := mustEngine(t, entry("bad", "cheap", bad, func(c *config.Plugin) { c.AllowBlocking = true }))
	r := e.Process(context.Background(), &core.Message{})
	m := r.Message
	if len(m.Artifacts) != 0 || len(m.Annotations) != 0 || len(m.Findings) != 0 || m.Score != 0 {
		t.Errorf("delta applied despite error: %+v", m)
	}
	run := r.Runs[0]
	if run.Error == "" || run.Findings != 0 || run.Score != 0 || run.Metrics != nil {
		t.Errorf("run %+v", run)
	}
	if r.Verdict.Disposition != core.Accept {
		t.Errorf("disposition %s", r.Verdict.Disposition)
	}
}
