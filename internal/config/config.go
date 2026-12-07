// Package config loads and validates the gateway configuration file.
package config

import (
	"errors"
	"fmt"
	"net/url"
	"os"
	"time"

	"gopkg.in/yaml.v3"

	"scalemail/internal/core"
	"scalemail/internal/orgctx"
)

type Config struct {
	Listen     Listen     `yaml:"listen"`
	Database   Database   `yaml:"database"`
	Quarantine Quarantine `yaml:"quarantine"`
	Policy     Policy     `yaml:"policy"`
	Plugins    []Plugin   `yaml:"plugins"`
	// Context is the company context plugins use (own domains, people,
	// partners, services, procedures). It is the initial value: the console
	// can replace it at run time. Empty domains default to
	// policy.local_domains. Parse validates and normalizes it.
	Context core.OrgContext `yaml:"context"`
	// Summary configures the optional model wording of the dashboard
	// digest. Off unless base_url and model are set.
	Summary Summary `yaml:"summary"`
}

// Summary is an OpenAI-compatible chat completions endpoint that rewrites
// the dashboard digest in a few sentences. It receives only counts, rule
// IDs, plugin, feed and sender domain names, never message content.
type Summary struct {
	BaseURL string `yaml:"base_url"` // e.g. http://ollama:11434/v1
	Model   string `yaml:"model"`
	// Timeout of one request; default 20s.
	Timeout time.Duration `yaml:"timeout"`
	// MaxTokens bounds the answer; default 300.
	MaxTokens int `yaml:"max_tokens"`
	// APIKeyEnv names the environment variable holding the key, if the
	// endpoint needs one. The key itself is never written in the file.
	APIKeyEnv string `yaml:"api_key_env"`
}

// Enabled reports whether the model wording is configured.
func (s Summary) Enabled() bool { return s.BaseURL != "" && s.Model != "" }

type Listen struct {
	// Milter is where Postfix connects, e.g. "tcp://0.0.0.0:6785".
	Milter string `yaml:"milter"`
	// HTTP serves the API and the web UI. Keep it on loopback or on an
	// internal network: there is no login.
	HTTP string `yaml:"http"`
}

type Database struct {
	Driver string `yaml:"driver"` // sqlite or postgres
	DSN    string `yaml:"dsn"`
}

type Quarantine struct {
	Dir string `yaml:"dir"`
	// Reinject is the Postfix listener that accepts released mail without
	// calling the gateway again, e.g. "postfix:10025".
	Reinject string `yaml:"reinject"`
}

type Policy struct {
	// A message whose score reaches a threshold gets that disposition.
	// They must satisfy 0 < tag <= quarantine <= reject.
	Thresholds Thresholds `yaml:"thresholds"`
	// LocalDomains decide the direction: mail from an authenticated user
	// is outbound, everything else is inbound.
	LocalDomains []string `yaml:"local_domains"`
	// HeaderPrefix names the headers added to delivered mail,
	// e.g. "X-Scalemail" gives X-Scalemail-Score.
	HeaderPrefix string `yaml:"header_prefix"`
}

type Thresholds struct {
	Tag        int `yaml:"tag"`
	Quarantine int `yaml:"quarantine"`
	Reject     int `yaml:"reject"`
}

// OnError says what the pipeline does when a plugin fails or times out.
type OnError string

const (
	OnErrorIgnore   OnError = "ignore"   // carry on as if the plugin found nothing
	OnErrorTempFail OnError = "tempfail" // ask the sender to retry later
)

type Plugin struct {
	// Name is unique and is what the UI and the stored findings show.
	Name string `yaml:"name"`
	// Type is "builtin" or "grpc".
	Type string `yaml:"type"`
	// Builtin is the registered ID of a compiled-in plugin.
	Builtin string `yaml:"builtin,omitempty"`
	// Address is host:port of a remote plugin.
	Address string `yaml:"address,omitempty"`

	Phase   string        `yaml:"phase"`
	Enabled *bool         `yaml:"enabled,omitempty"` // default true
	Timeout time.Duration `yaml:"timeout,omitempty"` // default 2s
	OnError OnError       `yaml:"on_error,omitempty"`
	// When is an expression over the message state; the plugin is skipped
	// when it is false. Empty means always. See docs/architecture.md.
	When string `yaml:"when,omitempty"`
	// AllowBlocking lets findings of this plugin force quarantine or
	// rejection through their action field.
	AllowBlocking bool `yaml:"allow_blocking,omitempty"`
	// MaxScore caps what one run of this plugin can add. Zero means no cap.
	MaxScore int `yaml:"max_score,omitempty"`
	// Settings are passed to a built-in plugin as they are. Remote plugins
	// configure themselves.
	Settings yaml.Node `yaml:"settings,omitempty"`
}

func (p Plugin) IsEnabled() bool { return p.Enabled == nil || *p.Enabled }

// ParsedPhase is valid after Validate.
func (p Plugin) ParsedPhase() core.Phase {
	ph, _ := core.ParsePhase(p.Phase)
	return ph
}

// DecodeSettings fills into from the settings block. With no settings it
// leaves into as it is.
func (p Plugin) DecodeSettings(into any) error {
	if p.Settings.IsZero() {
		return nil
	}
	return p.Settings.Decode(into)
}

func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func Parse(data []byte) (*Config, error) {
	cfg := Default()
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	for i := range cfg.Plugins {
		p := &cfg.Plugins[i]
		if p.Timeout == 0 {
			p.Timeout = 2 * time.Second
		}
		if p.OnError == "" {
			p.OnError = OnErrorIgnore
		}
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	if len(cfg.Context.Domains) == 0 {
		cfg.Context.Domains = append([]string(nil), cfg.Policy.LocalDomains...)
	}
	oc, err := orgctx.Normalize(cfg.Context)
	if err != nil {
		return nil, fmt.Errorf("config: %w", err)
	}
	cfg.Context = oc
	if cfg.Summary.Timeout == 0 {
		cfg.Summary.Timeout = 20 * time.Second
	}
	if cfg.Summary.MaxTokens == 0 {
		cfg.Summary.MaxTokens = 300
	}
	return cfg, nil
}

func Default() *Config {
	return &Config{
		Listen:     Listen{Milter: "tcp://0.0.0.0:6785", HTTP: "127.0.0.1:8080"},
		Database:   Database{Driver: "sqlite", DSN: "/var/lib/scalemail/scalemail.db"},
		Quarantine: Quarantine{Dir: "/var/lib/scalemail/quarantine"},
		Policy: Policy{
			Thresholds:   Thresholds{Tag: 5, Quarantine: 10, Reject: 20},
			HeaderPrefix: "X-Scalemail",
		},
	}
}

func (c *Config) Validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if c.Database.Driver != "sqlite" && c.Database.Driver != "postgres" {
		fail("database.driver: %q is not sqlite or postgres", c.Database.Driver)
	}
	t := c.Policy.Thresholds
	if t.Tag <= 0 || t.Tag > t.Quarantine || t.Quarantine > t.Reject {
		fail("policy.thresholds: need 0 < tag <= quarantine <= reject, got %d, %d, %d", t.Tag, t.Quarantine, t.Reject)
	}

	seen := map[string]bool{}
	for i, p := range c.Plugins {
		where := fmt.Sprintf("plugins[%d] (%s)", i, p.Name)
		if p.Name == "" {
			fail("%s: name is required", where)
		}
		if seen[p.Name] {
			fail("%s: name is used twice", where)
		}
		seen[p.Name] = true
		switch p.Type {
		case "builtin":
			if p.Builtin == "" {
				fail("%s: builtin is required for type builtin", where)
			}
		case "grpc":
			if p.Address == "" {
				fail("%s: address is required for type grpc", where)
			}
		default:
			fail("%s: type %q is not builtin or grpc", where, p.Type)
		}
		if _, ok := core.ParsePhase(p.Phase); !ok {
			fail("%s: phase %q is not extract, normalize, cheap, network or expensive", where, p.Phase)
		}
		if p.OnError != OnErrorIgnore && p.OnError != OnErrorTempFail {
			fail("%s: on_error %q is not ignore or tempfail", where, p.OnError)
		}
		if p.Timeout < 0 || p.MaxScore < 0 {
			fail("%s: timeout and max_score must not be negative", where)
		}
	}
	if sm := c.Summary; sm.BaseURL != "" || sm.Model != "" {
		if u, err := url.Parse(sm.BaseURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil {
			fail("summary.base_url: %q is not an http or https URL without credentials", sm.BaseURL)
		}
		if sm.Model == "" {
			fail("summary.model is required with summary.base_url")
		}
	}
	if c.Summary.Timeout < 0 || c.Summary.MaxTokens < 0 {
		fail("summary: timeout and max_tokens must not be negative")
	}
	return errors.Join(errs...)
}
