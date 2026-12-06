package config

import (
	"os"
	"strings"
	"testing"
	"time"

	"mailgate/internal/core"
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
