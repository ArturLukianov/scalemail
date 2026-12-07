package config

import (
	"os"
	"strings"
	"testing"
	"time"

	"scalemail/internal/core"
)

func TestExampleConfigLoads(t *testing.T) {
	data, err := os.ReadFile("../../deploy/gateway/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Plugins) == 0 {
		t.Fatal("the example has no plugins")
	}
	for _, p := range cfg.Plugins {
		if p.Name == "llm" {
			if p.ParsedPhase() != core.PhaseExpensive || p.Timeout != 20*time.Second || p.When == "" {
				t.Errorf("llm entry read wrongly: %+v", p)
			}
			return
		}
	}
	t.Error("the example has no llm plugin")
}

func TestSettingsReachThePlugin(t *testing.T) {
	cfg, err := Parse([]byte(`
plugins:
  - name: p
    type: builtin
    builtin: x
    phase: cheap
    settings:
      limit: 3
`))
	if err != nil {
		t.Fatal(err)
	}
	var s struct {
		Limit int `yaml:"limit"`
	}
	if err := cfg.Plugins[0].DecodeSettings(&s); err != nil || s.Limit != 3 {
		t.Errorf("got %+v, %v", s, err)
	}
	if !cfg.Plugins[0].IsEnabled() || cfg.Plugins[0].Timeout != 2*time.Second || cfg.Plugins[0].OnError != OnErrorIgnore {
		t.Errorf("defaults not applied: %+v", cfg.Plugins[0])
	}
}

func TestValidateReportsEveryProblem(t *testing.T) {
	_, err := Parse([]byte(`
database: {driver: oracle}
policy: {thresholds: {tag: 10, quarantine: 5, reject: 20}}
plugins:
  - {name: a, type: builtin, phase: cheap}
  - {name: a, type: grpc, phase: later}
  - {name: b, type: wasm, phase: cheap, on_error: explode}
`))
	if err == nil {
		t.Fatal("no error")
	}
	for _, want := range []string{
		"oracle", "thresholds", "builtin is required", "used twice",
		"address is required", `phase "later"`, `type "wasm"`, `on_error "explode"`,
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q:\n%v", want, err)
		}
	}
}

func TestSummary(t *testing.T) {
	cfg, err := Parse([]byte("summary: {base_url: 'http://ollama:11434/v1', model: qwen3, api_key_env: SUMMARY_KEY}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Summary.Enabled() || cfg.Summary.Timeout != 20*time.Second || cfg.Summary.MaxTokens != 300 {
		t.Errorf("summary %+v", cfg.Summary)
	}
	if cfg, _ := Parse(nil); cfg.Summary.Enabled() {
		t.Error("enabled by default")
	}
	for _, bad := range []string{
		"summary: {base_url: 'http://x/v1'}",
		"summary: {model: m}",
		"summary: {base_url: 'ftp://x', model: m}",
		"summary: {base_url: 'https://user:key@x/v1', model: m}",
	} {
		if _, err := Parse([]byte(bad)); err == nil || !strings.Contains(err.Error(), "summary") {
			t.Errorf("%s: %v", bad, err)
		}
	}
}

func TestContext(t *testing.T) {
	cfg, err := Parse([]byte("policy:\n  local_domains: [corp.test]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.Context.Domains) != 1 || cfg.Context.Domains[0] != "corp.test" || cfg.Context.Revision == "" {
		t.Errorf("domains should default to the local domains: %+v", cfg.Context)
	}
	cfg, err = Parse([]byte("policy:\n  local_domains: [corp.test]\ncontext:\n  name: Corp\n  domains: [Corp.Example]\n" +
		"  people: [{name: Alice Lab, address: alice@corp.example, role: CEO}]\n" +
		"  procedures: [{topic: Password reset, text: \"Only at login.corp.example.\"}]\n" +
		"  trusted_domains: [Payroll.Example]\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Context.Domains[0] != "corp.example" || cfg.Context.People[0].Role != "CEO" || cfg.Context.Procedures[0].Topic != "Password reset" ||
		len(cfg.Context.TrustedDomains) != 1 || cfg.Context.TrustedDomains[0] != "payroll.example" {
		t.Errorf("context read wrongly: %+v", cfg.Context)
	}
	if _, err := Parse([]byte("context:\n  domains: [192.0.2.1]\n")); err == nil || !strings.Contains(err.Error(), "domains[0]") {
		t.Errorf("invalid context accepted or error unclear: %v", err)
	}
}

func TestBlocklist(t *testing.T) {
	cfg, err := Parse([]byte(`
policy:
  thresholds: {tag: 5, quarantine: 10, reject: 20}
  local_domains: [corp.test]
blocklist:
  - value: Bad@Evil.TEST
    note: known sender
  - value: "*.spam.test"
    action: quarantine
    expires: 2030-01-02T03:04:05Z
`))
	if err != nil {
		t.Fatal(err)
	}
	b := cfg.Blocklist
	if len(b) != 2 || b[0].Kind != "address" || b[0].Value != "bad@evil.test" || b[0].Action != "reject" ||
		b[1].Kind != "domain" || b[1].Value != "spam.test" || b[1].Action != "quarantine" || b[1].Expires == nil {
		t.Fatalf("blocklist %+v", b)
	}
	_, err = Parse([]byte(`
policy:
  thresholds: {tag: 5, quarantine: 10, reject: 20}
  local_domains: [corp.test]
blocklist:
  - value: co.uk
  - value: corp.test
  - value: evil.test
    action: drop
  - value: a.test
  - value: A.test
`))
	for _, want := range []string{"blocklist[0]", "public suffix", "blocklist[1]", "own domain", "blocklist[2]: action", "blocklist[4]: a.test is listed twice"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error %v does not mention %q", err, want)
		}
	}
}
