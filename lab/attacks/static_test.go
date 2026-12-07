package attacks

import (
	"bytes"
	"context"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"scalemail/internal/config"
	"scalemail/internal/core"
	"scalemail/internal/pipeline"
	"scalemail/internal/plugins"

	_ "scalemail/internal/plugins/extract"
	_ "scalemail/internal/plugins/heuristics"
	_ "scalemail/internal/plugins/normalize"
	_ "scalemail/internal/plugins/trust"
)

// update rewrites static.golden from the current results:
//
//	go test ./lab/attacks -run TestStaticMatrix -update
var update = flag.Bool("update", false, "rewrite static.golden")

const (
	labConfig = "../gateway.yaml"
	golden    = "static.golden"
)

// staticEngine is the lab pipeline without the stages that need the
// network or another process: the extractors, the normalizer, trust and
// heuristics, with the settings of lab/gateway.yaml. Auth (DNS), the
// indicator feeds and the LLM are left out, so this pins what the message
// alone gives away. Without auth, trust can only recognise authenticated
// internal submission, never a DMARC pass.
func staticEngine(t *testing.T) (*pipeline.Engine, config.Thresholds) {
	t.Helper()
	cfg, err := config.Load(labConfig)
	if err != nil {
		t.Fatal(err)
	}
	var ps []pipeline.Plugin
	for _, pc := range cfg.Plugins {
		switch pc.Builtin {
		case "extract-mime", "extract-urls", "extract-qr", "normalize-idn", "trust", "heuristics":
		default:
			continue
		}
		if !pc.IsEnabled() {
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
	// The lab's company context, as the gateway hands it to every message.
	org := cfg.Context
	e.SetOrgSource(func() *core.OrgContext { return &org })
	return e, cfg.Policy.Thresholds
}

// envelope is what the lab sender of a sample gives the gateway.
func envelope(s Sample) core.Envelope {
	switch s.Sender {
	case "partner":
		return core.Envelope{ClientIP: "10.77.0.30", MailFrom: "carol@partner.test"}
	case "trusted":
		return core.Envelope{ClientIP: "10.77.0.30", MailFrom: "no-reply@lumenid.test"}
	case "internal":
		return core.Envelope{ClientIP: "10.77.0.30", MailFrom: "bob@corp.test", AuthUser: "bob@corp.test"}
	}
	return core.Envelope{ClientIP: "10.77.0.66", MailFrom: "sender@evil.test"}
}

type staticResult struct {
	disposition string
	score       int
	rules       []string
	topic       string // topic.account, which opens the LLM gate in the lab
	trusted     bool   // trust.sender

	// For the multilingual set only; String leaves them out for the
	// English samples, so that their golden lines stay as they were.
	i18n bool
	lang string // lang.guess/lang.script/lang.covered
	gate bool   // the LLM entry's when expression of lab/gateway.yaml is true
}

func (r staticResult) String() string {
	s := fmt.Sprintf("%s\t%d\t%s\t%s", r.disposition, r.score, strings.Join(r.rules, " "), r.topic)
	if r.trusted {
		s += "\ttrusted"
	}
	if r.i18n {
		gate := "no"
		if r.gate {
			gate = "yes"
		}
		s += "\tlang=" + r.lang + "\tllm-gate=" + gate
	}
	return s
}

func runStatic(t *testing.T, e *pipeline.Engine, s Sample, raw []byte) staticResult {
	t.Helper()
	res, _ := runStaticMsg(t, e, s, raw)
	return res
}

func runStaticMsg(t *testing.T, e *pipeline.Engine, s Sample, raw []byte) (staticResult, *core.Message) {
	t.Helper()
	crlf := bytes.ReplaceAll(bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n")), []byte("\n"), []byte("\r\n"))
	m := &core.Message{Raw: crlf, Envelope: envelope(s)}
	m.Envelope.RcptTo = []string{alice}
	r := e.Process(context.Background(), m)
	ann := r.Message.Annotations
	res := staticResult{disposition: r.Verdict.Disposition.String(), score: r.Verdict.Score,
		topic: ann["topic.account"], trusted: ann["trust.sender"] == "true",
		i18n: s.Lang != "", lang: ann["lang.guess"] + "/" + ann["lang.script"] + "/" + ann["lang.covered"]}
	if res.i18n {
		gate, err := pipeline.EvalWhen(llmWhen(t), r.Message)
		if err != nil {
			t.Fatal(err)
		}
		res.gate = gate
	}
	for _, f := range r.Message.Findings {
		if f.EffectiveScore() > 0 && !slices.Contains(res.rules, f.RuleID) {
			res.rules = append(res.rules, f.RuleID)
		}
	}
	slices.Sort(res.rules)
	return res, r.Message
}

// llmWhen is the gate of the LLM entry in lab/gateway.yaml. The static
// runner leaves the model out but reports whether it would have been asked.
func llmWhen(t *testing.T) string {
	t.Helper()
	cfg, err := config.Load(labConfig)
	if err != nil {
		t.Fatal(err)
	}
	for _, pc := range cfg.Plugins {
		if pc.Name == "llm" {
			return pc.When
		}
	}
	t.Fatal("no llm entry in " + labConfig)
	return ""
}

// TestSamplesUpToDate: the files on disk are what the generator writes, so
// the lab runner and this test see the same messages as samples.go.
func TestSamplesUpToDate(t *testing.T) {
	ids := map[string]bool{}
	for _, s := range All() {
		if ids[s.ID] {
			t.Errorf("duplicate sample id %s", s.ID)
		}
		ids[s.ID] = true
		got, err := os.ReadFile(filepath.Join("samples", s.ID+".eml"))
		if err != nil || !bytes.Equal(got, s.Bytes()) {
			t.Errorf("samples/%s.eml is missing or stale; run go run ./lab/attacks/gen", s.ID)
		}
		if !bytes.Contains(s.Bytes(), []byte("@")) {
			t.Errorf("%s: no addresses", s.ID)
		}
		switch {
		case s.Legit && s.Min != "accept", !s.Legit && s.Min != "tag" && s.Min != "quarantine":
			t.Errorf("%s: min %q does not fit its class", s.ID, s.Min)
		}
	}
	files, _ := filepath.Glob(filepath.Join("samples", "*.eml"))
	if len(files) != len(All()) {
		t.Errorf("%d files in samples/, %d samples; run go run ./lab/attacks/gen", len(files), len(All()))
	}
	if m, err := os.ReadFile("manifest.tsv"); err != nil || !bytes.Equal(m, Manifest()) {
		t.Error("manifest.tsv is stale; run go run ./lab/attacks/gen")
	}
	if m, err := os.ReadFile("manifest-i18n.tsv"); err != nil || !bytes.Equal(m, ManifestI18n()) {
		t.Error("manifest-i18n.tsv is stale; run go run ./lab/attacks/gen")
	}
	for _, s := range Multilingual() {
		if !slices.Contains([]string{"ru", "zh", "uk", "de"}, s.Lang) || !strings.HasPrefix(s.ID, s.Lang+"-") && !strings.HasPrefix(s.ID, "ho-"+s.Lang+"-") {
			t.Errorf("%s: language %q does not fit the id", s.ID, s.Lang)
		}
		if s.HeldOut != strings.HasPrefix(s.ID, "ho-") {
			t.Errorf("%s: held-out samples, and only they, start with ho-", s.ID)
		}
	}
}

// TestInert: no sample carries anything that would act if opened by
// mistake, beyond the placeholders: every host is under .test or .example
// or is one of the few real vendor hosts the "abuse of a legitimate
// service" samples need, with made-up paths.
func TestInert(t *testing.T) {
	realHosts := []string{"docs.google.com", "www.google.com", "microsoft.com", "login.microsoftonline.com", "www.w3.org", "corp-test-sso.top"}
	e, _ := staticEngine(t)
	for _, s := range All() {
		raw := string(s.Bytes())
		hosts := hostsIn(raw)
		// A body in base64 or quoted-printable hides its links from the raw
		// scan; the extractor's URL artifacts show them.
		_, m := runStaticMsg(t, e, s, s.Bytes())
		for _, a := range m.ArtifactsOf(core.ArtifactURL) {
			hosts = append(hosts, hostsIn(a.Value)...)
		}
		for _, h := range hosts {
			if strings.HasSuffix(h, ".test") || strings.HasSuffix(h, ".example") || slices.Contains(realHosts, h) ||
				strings.HasPrefix(h, "198.51.100.") {
				continue
			}
			t.Errorf("%s: host %q is not a lab host", s.ID, h)
		}
	}
}

// hostsIn finds hosts of http(s) URLs in the readable parts of a sample.
func hostsIn(raw string) []string {
	var out []string
	for _, pfx := range []string{"http://", "https://", "https%3A%2F%2F"} {
		for rest := raw; ; {
			i := strings.Index(rest, pfx)
			if i < 0 {
				break
			}
			rest = rest[i+len(pfx):]
			j := strings.IndexAny(rest, "/?#\"'<> \n%&")
			if j < 0 {
				j = len(rest)
			}
			out = append(out, strings.ToLower(rest[:j]))
		}
	}
	return out
}

// TestStaticMatrix pins the result of the static stages for every sample
// in static.golden: a change in detection, better or worse, shows up as a
// difference here and is accepted with -update. Legitimate look-alikes must
// stay below the tag threshold whatever the golden file says.
func TestStaticMatrix(t *testing.T) {
	e, th := staticEngine(t)
	want := map[string]string{}
	if b, err := os.ReadFile(golden); err == nil {
		for _, line := range strings.Split(string(b), "\n") {
			if line == "" || strings.HasPrefix(line, "#") {
				continue
			}
			id, rest, _ := strings.Cut(line, "\t")
			want[id] = rest
		}
	}
	var out strings.Builder
	out.WriteString("# Static stages (extract, normalize, trust, heuristics) per sample: id, disposition, score, rules,\n")
	out.WriteString("# account topic (opens the lab's LLM gate), \"trusted\" when trust.sender is set.\n")
	out.WriteString("# Regenerate with: go test ./lab/attacks -run TestStaticMatrix -update\n")
	met := 0
	for _, s := range All() {
		r := runStatic(t, e, s, s.Bytes())
		fmt.Fprintf(&out, "%s\t%s\n", s.ID, r)
		if s.Legit && r.score >= th.Tag {
			t.Errorf("%s (legitimate): %s, want accept", s.ID, r)
		}
		if meets(r.disposition, s.Min) {
			met++
		}
		if !*update && want[s.ID] != r.String() {
			t.Errorf("%s: static result changed\n  got  %s\n  want %s\n(go test ./lab/attacks -run TestStaticMatrix -update to accept)", s.ID, r, want[s.ID])
		}
	}
	t.Logf("%d of %d samples reach their minimum outcome on the static stages alone", met, len(All()))
	if *update {
		if err := os.WriteFile(golden, []byte(out.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

// meets says whether a disposition is at least min (for legitimate mail:
// exactly accept).
func meets(disposition, min string) bool {
	rank := map[string]int{"accept": 0, "tag": 1, "quarantine": 2, "reject": 3}
	if min == "accept" {
		return disposition == "accept"
	}
	return rank[disposition] >= rank[min]
}
