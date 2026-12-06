package llm

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestExampleConfig(t *testing.T) {
	t.Setenv("DEEPSEEK_API_KEY", "")
	t.Setenv("PLUGIN_LLM_ORDER", "")
	cfg, err := LoadConfig("../../../deploy/plugin-llm/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := cfg.validate(); err != nil {
		t.Fatal(err)
	}
	if cfg.QueueTimeout != 5*time.Second || cfg.Backends[1].PriceOutput != 1.20 {
		t.Errorf("parsed %+v", cfg)
	}
	use, skipped, err := cfg.resolve()
	if err != nil {
		t.Fatal(err)
	}
	if len(use) != 1 || use[0].Name != "local" || len(skipped) != 1 {
		t.Errorf("without a key: use %+v, skipped %v", use, skipped)
	}

	t.Setenv("DEEPSEEK_API_KEY", "k")
	t.Setenv("PLUGIN_LLM_ORDER", "deepseek, local")
	cfg, _ = LoadConfig("../../../deploy/plugin-llm/config.example.yaml")
	use, _, err = cfg.resolve()
	if err != nil || len(use) != 2 || use[0].Name != "deepseek" || use[0].apiKey != "k" {
		t.Errorf("with key and order: %+v %v", use, err)
	}
	if _, err := New(cfg, quietLog()); err != nil {
		t.Errorf("New: %v", err)
	}

	t.Setenv("PLUGIN_LLM_ORDER", "fake")
	cfg, _ = LoadConfig("../../../deploy/plugin-llm/config.example.yaml")
	p, err := New(cfg, quietLog())
	if err != nil || len(p.backends) != 1 || p.backends[0].Name() != "fake" {
		t.Errorf("fake only: %v", err)
	}
}

func TestConfigValidation(t *testing.T) {
	tests := []struct {
		name   string
		mutate func(*Config)
		want   string
	}{
		{"injection below verdict", func(c *Config) { c.Scores.Injection = 5 }, "scores.injection"},
		{"no concurrency", func(c *Config) { c.MaxConcurrent = 0 }, "max_concurrent"},
		{"unknown type", func(c *Config) { c.Backends[0].Type = "anthropic" }, "type"},
		{"missing model", func(c *Config) { c.Backends[0] = BackendConfig{Name: "x", Type: "openai", BaseURL: "http://x"} }, "model"},
		{"negative price", func(c *Config) { c.Backends[0].PriceInput = -1 }, "negative"},
		{"duplicate name", func(c *Config) { c.Backends = append(c.Backends, c.Backends[0]) }, "unique"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := DefaultConfig()
			cfg.Backends = []BackendConfig{{Name: "fake", Type: "fake"}}
			tt.mutate(&cfg)
			err := cfg.validate()
			if err == nil || !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error %v, want mention of %q", err, tt.want)
			}
		})
	}
}

func TestKeyFromFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "key")
	os.WriteFile(path, []byte("file-key\n"), 0o600)
	cfg := Config{Backends: []BackendConfig{{Name: "d", Type: "openai", APIKeyFile: path}}}
	use, _, err := cfg.resolve()
	if err != nil || use[0].apiKey != "file-key" {
		t.Errorf("%+v %v", use, err)
	}
}
