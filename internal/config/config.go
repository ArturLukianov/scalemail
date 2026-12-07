// Package config loads and validates the gateway configuration file.
package config

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"scalemail/internal/blocklist"
	"scalemail/internal/core"
	"scalemail/internal/orgctx"
)

type Config struct {
	Listen     Listen     `yaml:"listen"`
	Database   Database   `yaml:"database"`
	Quarantine Quarantine `yaml:"quarantine"`
	Policy     Policy     `yaml:"policy"`
	Plugins    []Plugin   `yaml:"plugins"`
	// Auth is the login of the web console and API.
	Auth Auth `yaml:"auth"`
	// Context is the company context plugins use (own domains, people,
	// partners, services, procedures). It is the initial value: the console
	// can replace it at run time. Empty domains default to
	// policy.local_domains. Parse validates and normalizes it.
	Context core.OrgContext `yaml:"context"`
	// Summary configures the optional model wording of the dashboard
	// digest. Off unless base_url and model are set.
	Summary Summary `yaml:"summary"`
	// Blocklist are blocked senders shipped with the deployment, in
	// addition to those added in the console, where these are read-only.
	// The blocklist plugin matches both.
	Blocklist []BlocklistEntry `yaml:"blocklist"`
}

// BlocklistEntry is a blocked sender address or domain (a domain covers its
// subdomains). Parse normalises Kind and Value.
type BlocklistEntry struct {
	Value  string `yaml:"value"`
	Kind   string `yaml:"kind"`   // address or domain; empty: decided from the value
	Action string `yaml:"action"` // reject (default) or quarantine
	Note   string `yaml:"note"`
	// Expires is optional: the entry stops matching at this time.
	Expires *time.Time `yaml:"expires"`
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
	// ExtraBody is merged into the request, for provider switches such as
	// reasoning_effort: none (qwen3 on Ollama) or DeepSeek's
	// thinking: {type: disabled}. Without it a thinking model can spend
	// max_tokens on its reasoning and return no answer.
	ExtraBody map[string]any `yaml:"extra_body"`
}

// Enabled reports whether the model wording is configured.
func (s Summary) Enabled() bool { return s.BaseURL != "" && s.Model != "" }

type Listen struct {
	// Milter is where Postfix connects, e.g. "tcp://0.0.0.0:6785".
	Milter string `yaml:"milter"`
	// HTTP serves the API and the web UI. With auth.mode none it must be
	// on loopback (or auth.allow_insecure_no_auth set). Before exposing it
	// put a TLS-terminating reverse proxy in front.
	HTTP string `yaml:"http"`
	// AllowedHosts are host names (without port) accepted in the Host
	// header besides IP addresses and localhost, e.g. the reverse proxy's
	// public name. Anything else gets 403 (DNS rebinding protection).
	AllowedHosts []string `yaml:"allowed_hosts"`
}

// Auth modes.
const (
	AuthNone  = "none"
	AuthLocal = "local"
)

type Auth struct {
	// Mode is none (no login, everybody is an administrator) or local
	// (users in the database, created with "gateway user add").
	Mode string `yaml:"mode"`
	// AllowInsecureNoAuth accepts mode none on a listener that is not on
	// loopback, for when something else limits who can reach it (the lab
	// publishes the port on the host's loopback only).
	AllowInsecureNoAuth bool `yaml:"allow_insecure_no_auth"`
	// CookieSecure marks the session cookie Secure even when the request
	// arrived over plain HTTP. Must be true behind a TLS-terminating
	// reverse proxy.
	CookieSecure bool `yaml:"cookie_secure"`
	// IdleTimeout ends a session not used for this long; default 2h.
	IdleTimeout time.Duration `yaml:"idle_timeout"`
	// MaxLifetime ends a session this long after login; default 12h.
	MaxLifetime time.Duration `yaml:"max_lifetime"`
	// TrustedProxies are addresses or CIDR ranges of reverse proxies whose
	// X-Forwarded-For header gives the client address (for login
	// throttling and the audit log). Empty: the header is ignored.
	TrustedProxies []string `yaml:"trusted_proxies"`
	// AuditKeep is how many audit log entries are kept, newest first;
	// default 100000, 0 keeps all.
	AuditKeep *int `yaml:"audit_keep"`
}

// AuditKeepOrDefault is AuditKeep with its default.
func (a Auth) AuditKeepOrDefault() int {
	if a.AuditKeep == nil {
		return 100_000
	}
	return *a.AuditKeep
}

// ProxyPrefixes parses TrustedProxies; valid after Validate.
func (a Auth) ProxyPrefixes() []netip.Prefix {
	var out []netip.Prefix
	for _, s := range a.TrustedProxies {
		if p, err := parsePrefix(s); err == nil {
			out = append(out, p)
		}
	}
	return out
}

func parsePrefix(s string) (netip.Prefix, error) {
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		return p.Masked(), err
	}
	a, err := netip.ParseAddr(s)
	if err != nil {
		return netip.Prefix{}, err
	}
	a = a.Unmap()
	return netip.PrefixFrom(a, a.BitLen()), nil
}

// IsLoopback reports whether a listen address host:port binds to loopback
// only.
func IsLoopback(hostport string) bool {
	host, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return false
	}
	if strings.EqualFold(host, "localhost") {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.Unmap().IsLoopback()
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
	if err := cfg.normalizeBlocklist(); err != nil {
		return nil, err
	}
	if cfg.Summary.Timeout == 0 {
		cfg.Summary.Timeout = 20 * time.Second
	}
	if cfg.Summary.MaxTokens == 0 {
		cfg.Summary.MaxTokens = 300
	}
	return cfg, nil
}

// normalizeBlocklist validates the blocklist entries with the console's
// rules, except that a domain of a partner, service or trusted domain is
// accepted (the file is the administrator's decision); own domains are
// refused all the same.
func (c *Config) normalizeBlocklist() error {
	var errs []error
	seen := map[string]bool{}
	for i := range c.Blocklist {
		e := &c.Blocklist[i]
		where := fmt.Sprintf("blocklist[%d]", i)
		kind, value, err := blocklist.ParseValue(e.Kind, e.Value)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
			continue
		}
		e.Kind, e.Value = kind, value
		if e.Action, err = blocklist.ParseAction(e.Action); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
		if e.Note, err = blocklist.CleanNote(e.Note); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", where, err))
		}
		if cf := blocklist.OrgConflict(kind, value, &c.Context); cf != nil && !cf.Forceable {
			errs = append(errs, fmt.Errorf("%s: %s", where, cf.Msg))
		}
		if seen[kind+" "+value] {
			errs = append(errs, fmt.Errorf("%s: %s is listed twice", where, value))
		}
		seen[kind+" "+value] = true
	}
	if len(c.Blocklist) > blocklist.MaxEntries {
		errs = append(errs, fmt.Errorf("blocklist: at most %d entries", blocklist.MaxEntries))
	}
	if err := errors.Join(errs...); err != nil {
		return fmt.Errorf("config: %w", err)
	}
	return nil
}

func Default() *Config {
	return &Config{
		Listen:     Listen{Milter: "tcp://0.0.0.0:6785", HTTP: "127.0.0.1:8080"},
		Database:   Database{Driver: "sqlite", DSN: "/var/lib/scalemail/scalemail.db"},
		Quarantine: Quarantine{Dir: "/var/lib/scalemail/quarantine"},
		Auth:       Auth{Mode: AuthNone, IdleTimeout: 2 * time.Hour, MaxLifetime: 12 * time.Hour},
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
	a := c.Auth
	switch a.Mode {
	case AuthLocal:
	case AuthNone:
		if !IsLoopback(c.Listen.HTTP) && !a.AllowInsecureNoAuth {
			fail("auth.mode none (no login) is only allowed when listen.http is on loopback, got %q: "+
				"set auth.mode: local and create an administrator with 'gateway -config FILE user add NAME --role admin', "+
				"or set auth.allow_insecure_no_auth: true if something else limits who can reach the listener", c.Listen.HTTP)
		}
	default:
		fail("auth.mode: %q is not none or local", a.Mode)
	}
	if a.IdleTimeout <= 0 || a.MaxLifetime <= 0 {
		fail("auth.idle_timeout and auth.max_lifetime must be positive")
	} else if a.IdleTimeout > a.MaxLifetime {
		fail("auth.idle_timeout must not be longer than auth.max_lifetime")
	}
	for _, p := range a.TrustedProxies {
		if _, err := parsePrefix(p); err != nil {
			fail("auth.trusted_proxies: %q is not an IP address or CIDR range", p)
		}
	}
	if a.AuditKeep != nil && *a.AuditKeep < 0 {
		fail("auth.audit_keep must not be negative")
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
