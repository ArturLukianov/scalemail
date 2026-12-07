package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scalemail/internal/archive"
	"scalemail/internal/config"
	"scalemail/internal/core"
)

// The replay configuration: extractors, auth (not run: recorded results
// put back), heuristics, domain age (not run either) and the LLM, which
// runs in-process on the fake backend.
const gatewayYAML = `
policy:
  thresholds: {tag: 5, quarantine: 10, reject: 20}
  local_domains: [scalemail.test]
plugins:
  - {name: mime, type: builtin, builtin: extract-mime, phase: extract}
  - {name: urls, type: builtin, builtin: extract-urls, phase: extract}
  - {name: idn, type: builtin, builtin: normalize-idn, phase: normalize}
  - {name: auth, type: builtin, builtin: auth, phase: network, settings: {authserv_id: mail.scalemail.test}}
  - {name: heuristics, type: builtin, builtin: heuristics, phase: network}
  - {name: domain-age, type: builtin, builtin: domain-age, phase: network, settings: {bootstrap_url: ""}}
  - {name: pagecheck, type: grpc, address: plugin-pagecheck:9000, phase: expensive}
  - {name: reports, type: builtin, builtin: reports, phase: network}
  - name: llm
    type: grpc
    address: 127.0.0.1:1
    phase: expensive
    timeout: 5s
    when: score >= 3 || annotations["topic.account"] != ""
`

const llmYAML = `
order: [fake]
backends:
  - {name: fake, type: fake, price_input_per_mtok: 1, price_output_per_mtok: 2}
`

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func corpus(t *testing.T) string {
	t.Helper()
	dir := filepath.Join(t.TempDir(), "archive")
	a, err := archive.New(archive.Options{Dir: dir, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 7, 10, 0, 0, 0, time.UTC)
	phish := "From: IT Desk <it@corp-support.example>\r\nTo: trap@scalemail.test\r\nSubject: Verify your account now\r\n" +
		"MIME-Version: 1.0\r\nContent-Type: text/plain\r\n\r\nYour account suspended. Verify your account within 24 hours: http://corp-support.example/login\r\n"
	ham := "From: news@ok.example\r\nTo: trap@scalemail.test\r\nSubject: Weekly digest\r\n\r\nNothing special this week.\r\n"
	for _, r := range []*core.Result{
		{Message: &core.Message{ID: "01PHISH", ReceivedAt: at, Direction: core.Inbound, Raw: []byte(phish),
			Envelope:    core.Envelope{ClientIP: "203.0.113.9", Helo: "x.example", MailFrom: "it@corp-support.example", RcptTo: []string{"trap@scalemail.test"}},
			Annotations: map[string]string{"auth.dmarc": "fail", "auth.spf": "fail", "trap": "true", "domain.newest": "corp-support.example", "llm.verdict": "phishing"},
			Findings: []core.Finding{
				{RuleID: "AUTH-SPF-FAIL", Plugin: "auth", Severity: core.SeverityWarning, Score: 3},
				{RuleID: "DOMAIN-NEW-SENDER", Plugin: "domain-age", Severity: core.SeverityCritical, Score: 5},
				{RuleID: "PAGE-CREDENTIAL-FORM", Plugin: "pagecheck", Severity: core.SeverityCritical, Score: 6},
				{RuleID: "LLM-PHISHING", Plugin: "llm", Severity: core.SeverityCritical, Score: 8},
			}},
			Verdict: core.Verdict{Disposition: core.Reject, Score: 22}},
		{Message: &core.Message{ID: "02HAM", ReceivedAt: at.Add(time.Hour), Direction: core.Inbound, Raw: []byte(ham),
			Envelope: core.Envelope{ClientIP: "198.51.100.7", MailFrom: "news@ok.example", RcptTo: []string{"trap@scalemail.test"}}},
			Verdict: core.Verdict{Disposition: core.Accept}},
	} {
		if _, err := a.Store(r); err != nil {
			t.Fatal(err)
		}
	}
	// A message without a sidecar, found in the export instead.
	day := filepath.Join(dir, "2026", "12", "07")
	if err := os.WriteFile(filepath.Join(day, "03NOSIDE.eml"), []byte(ham), 0o640); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestReplay(t *testing.T) {
	dir := corpus(t)
	tmp := t.TempDir()
	cfgPath, llmPath, expPath := filepath.Join(tmp, "gw.yaml"), filepath.Join(tmp, "llm.yaml"), filepath.Join(tmp, "messages.jsonl")
	for p, s := range map[string]string{cfgPath: gatewayYAML, llmPath: llmYAML,
		expPath: `{"id":"03NOSIDE","received_at":"2026-12-07T12:00:00Z","direction":"inbound","client_ip":"192.0.2.1","mail_from":"a@b.example","recipients":["x@scalemail.test"],"disposition":"tag","score":6,"trap":true,"rules":[{"id":"HEUR-X","score":6}],"label":""}` + "\n"} {
		if err := os.WriteFile(p, []byte(s), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	out := filepath.Join(tmp, "out")
	n, err := run(context.Background(), options{dir: dir, export: expPath, config: cfgPath, llmConfig: llmPath, out: out, timeout: 30 * time.Second}, quiet())
	if err != nil || n != 3 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	f, _ := os.Open(filepath.Join(out, "results.jsonl"))
	defer f.Close()
	res := map[string]Result{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Result
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		res[r.ID] = r
	}
	p := res["01PHISH"]
	if p.Original.Disposition != "reject" || !p.Trap || p.Error != "" {
		t.Errorf("phish %+v", p)
	}
	// Recorded auth, domain-age and page findings are put back; the
	// recorded LLM finding is not (the LLM runs again).
	for _, want := range []string{"AUTH-SPF-FAIL", "DOMAIN-NEW-SENDER", "PAGE-CREDENTIAL-FORM"} {
		if !strings.Contains(strings.Join(p.Reused, " "), want) || !strings.Contains(strings.Join(p.Replay.Rules, " "), want) {
			t.Errorf("%s not reused: reused %v, rules %v", want, p.Reused, p.Replay.Rules)
		}
	}
	if strings.Contains(strings.Join(p.Reused, " "), "LLM-") {
		t.Error("recorded LLM finding reused")
	}
	if p.Replay.LLMVerdict == "" || !strings.HasPrefix(p.Replay.LLMModel, "fake/") || p.Replay.TokensIn == 0 {
		t.Errorf("the fake model was not asked: %+v", p.Replay)
	}
	h := res["02HAM"]
	if h.Original.Disposition != "accept" || h.Replay.Disposition != "accept" || len(h.Reused) != 0 {
		t.Errorf("ham %+v", h)
	}
	ns := res["03NOSIDE"]
	if ns.NoRecord || ns.Original.Disposition != "tag" || !ns.Trap {
		t.Errorf("export fallback %+v", ns)
	}
	sum, _ := os.ReadFile(filepath.Join(out, "summary.md"))
	for _, want := range []string{"# Replay of 3 messages", "Not run (recorded results reused or no meaning offline): auth, domain-age, pagecheck, reports",
		"| reject |", "Asked in both runs: 1", "| fake/keywords |"} {
		if !strings.Contains(string(sum), want) {
			t.Errorf("summary lacks %q:\n%s", want, sum)
		}
	}
}

func TestRerunNetworkStillNeverFetchesPages(t *testing.T) {
	dir := corpus(t)
	tmp := t.TempDir()
	cfgPath, llmPath := filepath.Join(tmp, "gw.yaml"), filepath.Join(tmp, "llm.yaml")
	_ = os.WriteFile(cfgPath, []byte(gatewayYAML), 0o600)
	_ = os.WriteFile(llmPath, []byte(llmYAML), 0o600)
	rp, err := newReplayer(context.Background(), mustLoad(t, cfgPath), options{rerunNetwork: true, requeryAuth: true, llmConfig: llmPath}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	defer rp.Close()
	if strings.Join(rp.skipped, ",") != "pagecheck,reports" {
		t.Errorf("skipped %v: without -pagecheck pages are never fetched", rp.skipped)
	}
	_ = dir
}

func mustLoad(t *testing.T, path string) *config.Config {
	t.Helper()
	c, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	return c
}
