package heuristics

import (
	"context"
	"io"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"

	"scalemail/internal/config"
	"scalemail/internal/core"
	"scalemail/internal/pipeline"
	"scalemail/internal/plugins"
)

const labConfig = "../../../lab/gateway.yaml"

// labEngine is the lab pipeline up to the cheap phase: the extractors, the
// normalizer and heuristics, built from lab/gateway.yaml.
func labEngine(t testing.TB) (*pipeline.Engine, config.Thresholds) {
	t.Helper()
	cfg, err := config.Load(labConfig)
	if err != nil {
		t.Fatal(err)
	}
	var ps []pipeline.Plugin
	for _, pc := range cfg.Plugins {
		switch pc.Builtin {
		case "extract-mime", "extract-urls", "extract-qr", "normalize-idn", "heuristics":
		default:
			continue
		}
		pl, err := plugins.New(pc.Builtin, pc.DecodeSettings)
		if err != nil {
			t.Fatalf("%s: %v", pc.Name, err)
		}
		ps = append(ps, pipeline.Plugin{Config: pc, Plugin: pl})
	}
	e, err := pipeline.New(cfg.Policy, ps, slog.New(slog.NewTextHandler(io.Discard, nil)))
	if err != nil {
		t.Fatal(err)
	}
	return e, cfg.Policy.Thresholds
}

func runLab(t *testing.T, e *pipeline.Engine, raw string) *core.Result {
	t.Helper()
	raw = strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\n", "\r\n")
	m := &core.Message{Raw: []byte(raw), Envelope: core.Envelope{ClientIP: "10.77.0.30", MailFrom: "carol@partner.test"}}
	return e.Process(context.Background(), m)
}

func heurRules(r *core.Result) []string {
	var ids []string
	for _, f := range r.Message.Findings {
		if strings.HasPrefix(f.RuleID, "HEUR-") {
			ids = append(ids, f.RuleID)
		}
	}
	slices.Sort(ids)
	return ids
}

// TestLabConfig: the lab entry is enabled, runs after auth and trust in the
// network phase (so that trusted senders skip the wording rules), and
// protects what the tests here assume.
func TestLabConfig(t *testing.T) {
	cfg, err := config.Load(labConfig)
	if err != nil {
		t.Fatal(err)
	}
	var entry *config.Plugin
	pos := map[string]int{}
	for i := range cfg.Plugins {
		pos[cfg.Plugins[i].Builtin] = i
		if cfg.Plugins[i].Builtin == "heuristics" {
			entry = &cfg.Plugins[i]
		}
	}
	if entry == nil || !entry.IsEnabled() || entry.Phase != "network" {
		t.Fatalf("heuristics entry missing, disabled or not in phase network: %+v", entry)
	}
	at, okA := pos["auth"]
	tr, okT := pos["trust"]
	if !okA || !okT || cfg.Plugins[at].Phase != "network" || cfg.Plugins[tr].Phase != "network" || !(at < tr && tr < pos["heuristics"]) {
		t.Errorf("want auth, trust, heuristics in this order in phase network: positions %v", pos)
	}
	s := DefaultSettings()
	if err := entry.DecodeSettings(&s); err != nil {
		t.Fatal(err)
	}
	want := labSettings()
	if !slices.Equal(s.ProtectedDomains, want.ProtectedDomains) || !slices.Equal(s.ProtectedNames, want.ProtectedNames) {
		t.Errorf("lab settings %v / %v, tests assume %v / %v", s.ProtectedDomains, s.ProtectedNames, want.ProtectedDomains, want.ProtectedNames)
	}
}

// TestLegitimateCorpus: ordinary mail stays below 3, so that it is neither
// tagged nor sent to the LLM stage (when: score >= 3).
func TestLegitimateCorpus(t *testing.T) {
	e, th := labEngine(t)
	for _, name := range []string{"legit-newsletter.eml", "legit-reply-chain.eml", "legit-calendar.eml", "legit-pdf.eml"} {
		t.Run(name, func(t *testing.T) {
			r := runLab(t, e, loadEML(t, name))
			if r.Verdict.Score >= 3 || r.Verdict.Score >= th.Tag {
				t.Errorf("score %d, findings %+v", r.Verdict.Score, r.Message.Findings)
			}
			if got := heurRules(r); len(got) > 0 {
				t.Logf("fired (below the threshold): %v", got)
			}
		})
	}
}

// TestAttackCorpus: each attack combines independent signals that together
// reach quarantine.
func TestAttackCorpus(t *testing.T) {
	e, th := labEngine(t)
	cases := []struct {
		file string
		want []string
	}{
		{"attack-ceo-fraud.eml", []string{"HEUR-DISPLAY-NAME-SPOOF", "HEUR-LOOKALIKE-DOMAIN", "HEUR-REPLY-TO-MISMATCH", "HEUR-URGENCY"}},
		{"attack-credential.eml", []string{"HEUR-HTML-FORM", "HEUR-LINK-TEXT-MISMATCH", "HEUR-URGENCY", "HEUR-URL-IP-HOST"}},
		{"attack-malware.eml", []string{"HEUR-ATTACHMENT-DOUBLE-EXT", "HEUR-ATTACHMENT-EXECUTABLE", "HEUR-ATTACHMENT-TYPE-MISMATCH"}},
	}
	for _, c := range cases {
		t.Run(c.file, func(t *testing.T) {
			r := runLab(t, e, loadEML(t, c.file))
			if got := heurRules(r); !slices.Equal(got, c.want) {
				t.Errorf("fired %v, want %v", got, c.want)
			}
			if r.Verdict.Score < th.Quarantine || r.Verdict.Disposition < core.Quarantine {
				t.Errorf("score %d (%v), want quarantine", r.Verdict.Score, r.Verdict.Disposition)
			}
		})
	}
}

// TestSingleRuleBelowQuarantine: no rule reaches quarantine on its own.
func TestSingleRuleBelowQuarantine(t *testing.T) {
	for _, r := range allRules {
		if s := max(effective(r.sev, r.score), effective(r.strongSev, r.strongScore)); s >= 10 || s < 1 {
			t.Errorf("%s scores %d", r.id, s)
		}
	}
}

func TestInfo(t *testing.T) {
	p := newLab(t)
	info := p.Info()
	if info.Name != "heuristics" || len(info.Rules) != len(allRules) {
		t.Fatalf("info %+v", info)
	}
	idRe := regexp.MustCompile(`^HEUR-[A-Z0-9]+(-[A-Z0-9]+)*$`)
	for _, r := range info.Rules {
		if !idRe.MatchString(r.ID) || r.Description == "" || r.DefaultSeverity < core.SeverityNotice {
			t.Errorf("bad rule %+v", r)
		}
	}
}

func TestSettings(t *testing.T) {
	m := prepare(t, plain(`From: "Alice Lab" <alice@c0rp.test>`, "hi"))

	s := labSettings()
	s.Disable = []string{"heur-lookalike-domain"}
	s.Scores = map[string]int{"HEUR-DISPLAY-NAME-SPOOF": 7}
	p, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	got, total := analyze(t, p, m)
	if _, ok := got["HEUR-LOOKALIKE-DOMAIN"]; ok {
		t.Error("disabled rule fired")
	}
	if f := got["HEUR-DISPLAY-NAME-SPOOF"]; f.EffectiveScore() != 7 || total != 7 {
		t.Errorf("override not applied: %+v, total %d", f, total)
	}
	for _, r := range p.Info().Rules {
		if r.ID == "HEUR-LOOKALIKE-DOMAIN" {
			t.Error("disabled rule still declared")
		}
	}

	s = labSettings()
	s.Scores = map[string]int{"HEUR-DISPLAY-NAME-SPOOF": 0, "HEUR-HTML-FORM": 4}
	p, err = New(s)
	if err != nil {
		t.Fatal(err)
	}
	got, _ = analyze(t, p, m)
	if f := got["HEUR-DISPLAY-NAME-SPOOF"]; f.Severity != core.SeverityInfo || f.EffectiveScore() != 0 {
		t.Errorf("score 0 should keep an informational finding: %+v", f)
	}
	pw := prepare(t, htmlMsg("", `<form><input type="password"></form>`))
	if got, _ := analyze(t, p, pw); got["HEUR-HTML-FORM"].EffectiveScore() != 4 {
		t.Errorf("override must apply to the strong form too: %+v", got["HEUR-HTML-FORM"])
	}

	for _, bad := range []Settings{
		{Disable: []string{"HEUR-NOPE"}},
		{Scores: map[string]int{"HEUR-NOPE": 1}},
		{Scores: map[string]int{"HEUR-URGENCY": -1}},
		{ProtectedDomains: []string{"   "}},
		{ProtectedDomains: []string{"192.0.2.1"}},
	} {
		if _, err := New(bad); err == nil {
			t.Errorf("New(%+v) accepted", bad)
		}
	}

	// No protected domains or names: the rules that need them stay quiet.
	p, err = New(DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := analyze(t, p, m); len(got) != 0 {
		t.Errorf("fired without protected data: %v", got)
	}
}

func TestEvidenceIsCleaned(t *testing.T) {
	m := prepare(t, withAttachment("", "invoice‮fdp.exe", "application/octet-stream", pePayload))
	got, _ := analyze(t, newLab(t), m)
	ev := got["HEUR-ATTACHMENT-DOUBLE-EXT"].Evidence
	if strings.ContainsRune(ev, '‮') || !strings.Contains(ev, "<U+202E>") {
		t.Errorf("bidi control not escaped: %q", ev)
	}
	long := strings.Repeat("é", 500)
	if c := clean(long, 200); len(c) > 200 || !strings.HasSuffix(c, "...") {
		t.Errorf("clean: %d bytes %q", len(c), c[len(c)-10:])
	}
	if got := evidence([]string{"a", "b", "a", "c", "d", "e", "f", "g"}); got != "a; b; c; d; e; and 2 more" {
		t.Errorf("evidence = %q", got)
	}
}

func TestEditDistance(t *testing.T) {
	for _, c := range []struct {
		a, b string
		want int
	}{
		{"corp.test", "corp.test", 0}, {"corp.test", "copr.test", 1}, {"corp.test", "corpp.test", 1},
		{"corp.test", "crp.test", 1}, {"corp.test", "cord.test", 1}, {"corp.test", "partner.test", 3},
	} {
		if got := editDistance(c.a, c.b, 2); got != c.want {
			t.Errorf("editDistance(%q, %q) = %d, want %d", c.a, c.b, got, c.want)
		}
	}
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := newLab(t).Process(ctx, &core.Message{}); err == nil {
		t.Error("cancelled context not honoured")
	}
}

// TestConcurrent runs one plugin on many messages at once; run with -race.
func TestConcurrent(t *testing.T) {
	p := newLab(t)
	msgs := []*core.Message{
		prepare(t, loadEML(t, "attack-ceo-fraud.eml")),
		prepare(t, loadEML(t, "attack-malware.eml")),
		prepare(t, loadEML(t, "legit-newsletter.eml")),
	}
	var wg sync.WaitGroup
	for i := range 30 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if _, err := p.Process(context.Background(), msgs[i%len(msgs)]); err != nil {
				t.Error(err)
			}
		}()
	}
	wg.Wait()
}
