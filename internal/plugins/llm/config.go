package llm

import (
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the plugin's own configuration. The gateway does not pass
// settings to remote plugins, so cmd/plugin-llm reads it from a YAML file and
// a few environment variables.
type Config struct {
	// Backends are tried in this order, or in the order of Order when set.
	Backends []BackendConfig `yaml:"backends"`
	// Order names the backends to use and the fallback order, e.g.
	// [local, deepseek] or [deepseek, local]. Empty means all of Backends
	// in the order they are written.
	Order []string `yaml:"order"`

	// MaxConcurrent bounds the model calls in flight. A burst of mail then
	// waits in a queue instead of opening hundreds of slow requests.
	MaxConcurrent int `yaml:"max_concurrent"`
	// QueueTimeout is how long a message may wait for a free slot before
	// the plugin gives up on it with an error.
	QueueTimeout time.Duration `yaml:"queue_timeout"`

	Cache  CacheConfig `yaml:"cache"`
	Input  InputConfig `yaml:"input"`
	Scores ScoreConfig `yaml:"scores"`
	// CallModelOnInjection still asks the model about a message that tried
	// to address the filter. Its answer is then recorded but never scored,
	// see Plugin.Process. Off by default: it costs money and shows the
	// attacker's instructions to the model for nothing.
	CallModelOnInjection bool `yaml:"call_model_on_injection"`
	// DailyLimit stops model calls for the rest of the UTC day once the
	// spend reaches it (see spend.go); zero means no limit.
	DailyLimit DailyLimit `yaml:"daily_limit"`
}

type BackendConfig struct {
	Name string `yaml:"name"`
	// Type is "openai" (any OpenAI-compatible chat completions API: Ollama,
	// DeepSeek) or "fake" (keyword answers, for tests and the lab).
	Type    string `yaml:"type"`
	BaseURL string `yaml:"base_url"`
	Model   string `yaml:"model"`
	// APIKeyEnv names the environment variable holding the key. A backend
	// that names one which is empty is left out with a warning, so the lab
	// runs without a key. APIKeyFile is the alternative for Docker secrets.
	APIKeyEnv  string `yaml:"api_key_env"`
	APIKeyFile string `yaml:"api_key_file"`
	// Prices in USD per million tokens. InputCached applies to input tokens
	// the provider reports as served from its own prompt cache.
	PriceInput       float64       `yaml:"price_input_per_mtok"`
	PriceInputCached float64       `yaml:"price_input_cached_per_mtok"`
	PriceOutput      float64       `yaml:"price_output_per_mtok"`
	Timeout          time.Duration `yaml:"timeout"`
	MaxTokens        int           `yaml:"max_tokens"`
	// ResponseFormat is "json_object" (default; Ollama and DeepSeek),
	// "json_schema" (Ollama and OpenAI) or "none".
	ResponseFormat string `yaml:"response_format"`
	// ExtraBody is merged into the request, for provider switches such as
	// DeepSeek's thinking: {type: disabled}.
	ExtraBody map[string]any `yaml:"extra_body"`

	apiKey string
}

type CacheConfig struct {
	Entries int           `yaml:"entries"` // 0 disables the cache
	TTL     time.Duration `yaml:"ttl"`
}

type InputConfig struct {
	// MaxTextTokens is the budget for the visible text. Tokens are
	// estimated from bytes, see approxTokens.
	MaxTextTokens  int `yaml:"max_text_tokens"`
	MaxLinks       int `yaml:"max_links"`
	MaxAttachments int `yaml:"max_attachments"`
	MaxFindings    int `yaml:"max_findings"`
	// MaxProfileTokens is the budget for the organisation profile (the
	// company context). What does not fit is left out, procedures first
	// from the last; 0 sends no profile.
	MaxProfileTokens int `yaml:"max_profile_tokens"`
}

// ScoreConfig gives the score of a verdict at confidence 1. The model's
// score is scaled by its confidence.
type ScoreConfig struct {
	Phishing   int `yaml:"phishing"`
	Fraud      int `yaml:"fraud"`
	Suspicious int `yaml:"suspicious"`
	// Injection must be at least the largest verdict score, so that adding
	// an injection to a message can never lower what the plugin adds.
	Injection int `yaml:"injection"`
	// AccountGate is the static score below which account mail reaches the
	// model only because of its topic (the lab's `when` asks the model at
	// score 3 or more, or for topic.account). Must match that gate.
	AccountGate int `yaml:"account_gate"`
	// ConsistentAccountMax caps what a phishing or fraud verdict adds to
	// such mail when every checkable fact is consistent with a genuine
	// account message (see consistentAccountMail); a suspicious verdict
	// then adds nothing. At most tag - 2 keeps the model from tagging it
	// alone: it needs one more finding.
	ConsistentAccountMax int `yaml:"consistent_account_max"`
}

func DefaultConfig() Config {
	return Config{
		MaxConcurrent: 4,
		QueueTimeout:  5 * time.Second,
		Cache:         CacheConfig{Entries: 2000, TTL: 24 * time.Hour},
		Input:         InputConfig{MaxTextTokens: 1500, MaxLinks: 25, MaxAttachments: 15, MaxFindings: 20, MaxProfileTokens: 1500},
		Scores:        ScoreConfig{Phishing: 8, Fraud: 8, Suspicious: 4, Injection: 8, AccountGate: 3, ConsistentAccountMax: 3},
	}
}

// LoadConfig reads the YAML file and applies the environment:
// PLUGIN_LLM_ORDER (comma-separated backend names) replaces order.
func LoadConfig(path string) (Config, error) {
	cfg := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("llm config: %w", err)
	}
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return cfg, fmt.Errorf("llm config %s: %w", path, err)
	}
	if v := strings.TrimSpace(os.Getenv("PLUGIN_LLM_ORDER")); v != "" {
		cfg.Order = nil
		for _, n := range strings.Split(v, ",") {
			if n = strings.TrimSpace(n); n != "" {
				cfg.Order = append(cfg.Order, n)
			}
		}
	}
	return cfg, nil
}

// resolveKeys reads API keys from the environment or files and returns the
// backends to use in fallback order. Backends whose key is missing are
// skipped and reported in skipped.
func (c *Config) resolve() (use []BackendConfig, skipped []string, err error) {
	byName := map[string]BackendConfig{}
	for _, b := range c.Backends {
		byName[b.Name] = b
	}
	order := c.Order
	if len(order) == 0 {
		for _, b := range c.Backends {
			order = append(order, b.Name)
		}
	}
	for _, n := range order {
		b, ok := byName[n]
		if !ok {
			return nil, nil, fmt.Errorf("llm config: order names unknown backend %q", n)
		}
		switch {
		case b.APIKeyFile != "":
			data, err := os.ReadFile(b.APIKeyFile)
			if err != nil {
				skipped = append(skipped, fmt.Sprintf("%s: key file: %v", b.Name, err))
				continue
			}
			b.apiKey = strings.TrimSpace(string(data))
		case b.APIKeyEnv != "":
			b.apiKey = strings.TrimSpace(os.Getenv(b.APIKeyEnv))
		}
		if (b.APIKeyEnv != "" || b.APIKeyFile != "") && b.apiKey == "" {
			skipped = append(skipped, fmt.Sprintf("%s: no API key", b.Name))
			continue
		}
		use = append(use, b)
	}
	if len(use) == 0 {
		return nil, skipped, errors.New("llm config: no usable backend")
	}
	return use, skipped, nil
}

func (c *Config) validate() error {
	var errs []error
	fail := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }
	if c.DailyLimit.USD < 0 || c.DailyLimit.Tokens < 0 {
		fail("daily_limit: usd and tokens must not be negative")
	}
	seen := map[string]bool{}
	for i, b := range c.Backends {
		where := fmt.Sprintf("backends[%d] (%s)", i, b.Name)
		if b.Name == "" || seen[b.Name] {
			fail("%s: name must be set and unique", where)
		}
		seen[b.Name] = true
		switch b.Type {
		case "fake":
		case "openai":
			if b.BaseURL == "" || b.Model == "" {
				fail("%s: base_url and model are required", where)
			}
		default:
			fail("%s: type %q is not openai or fake", where, b.Type)
		}
		switch b.ResponseFormat {
		case "", "json_object", "json_schema", "none":
		default:
			fail("%s: response_format %q is not json_object, json_schema or none", where, b.ResponseFormat)
		}
		if b.PriceInput < 0 || b.PriceInputCached < 0 || b.PriceOutput < 0 || b.Timeout < 0 || b.MaxTokens < 0 {
			fail("%s: prices, timeout and max_tokens must not be negative", where)
		}
	}
	if c.MaxConcurrent < 1 {
		fail("max_concurrent must be at least 1")
	}
	if c.QueueTimeout <= 0 {
		fail("queue_timeout must be positive")
	}
	if c.Cache.Entries < 0 || c.Cache.TTL < 0 {
		fail("cache: entries and ttl must not be negative")
	}
	in := c.Input
	if in.MaxTextTokens < 1 || in.MaxLinks < 0 || in.MaxAttachments < 0 || in.MaxFindings < 0 || in.MaxProfileTokens < 0 {
		fail("input: max_text_tokens must be positive and the other limits not negative")
	}
	s := c.Scores
	if s.Phishing < 0 || s.Fraud < 0 || s.Suspicious < 0 || s.AccountGate < 0 || s.ConsistentAccountMax < 0 {
		fail("scores must not be negative")
	}
	if s.Injection < max(s.Phishing, s.Fraud, s.Suspicious) {
		fail("scores.injection (%d) must be at least the largest verdict score (%d): otherwise an injection that fools the model could lower the score", s.Injection, max(s.Phishing, s.Fraud, s.Suspicious))
	}
	return errors.Join(errs...)
}
