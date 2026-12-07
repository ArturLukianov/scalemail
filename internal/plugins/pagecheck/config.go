package pagecheck

import (
	"fmt"
	"net/netip"
	"net/url"
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the YAML configuration of the pagecheck process, see
// deploy/plugin-pagecheck/config.example.yaml.
type Config struct {
	// MaxURLs bounds the pages fetched for one message; MaxPerHost the
	// pages from one host among them.
	MaxURLs    int `yaml:"max_urls"`
	MaxPerHost int `yaml:"max_per_host"`
	// FetchTimeout bounds one page with its redirects and body; Budget all
	// fetches of one message (they run concurrently). Keep Budget below the
	// gateway's timeout for this plugin.
	FetchTimeout time.Duration `yaml:"fetch_timeout"`
	Budget       time.Duration `yaml:"budget"`
	// MaxBytes bounds one response body; a longer page is cut and the cut
	// part analysed.
	MaxBytes     int64 `yaml:"max_bytes"`
	MaxRedirects int   `yaml:"max_redirects"`
	// AllowedPorts are the TCP ports a URL may use (default 80 and 443).
	AllowedPorts []int `yaml:"allowed_ports"`
	// AllowPrivateCIDRs exists only so that a lab on a private network can
	// be reached. Never set it in production. Link-local addresses (cloud
	// metadata) stay refused whatever it says.
	AllowPrivateCIDRs []string `yaml:"allow_private_cidrs"`
	UserAgent         string   `yaml:"user_agent"`
	// SkipDomains are never fetched (with their subdomains), in addition to
	// the own, service and partner domains of the company context.
	SkipDomains []string `yaml:"skip_domains"`
	// CacheTTL and CacheSize: the result per URL is kept so that a
	// campaign sent to many recipients is fetched once.
	CacheTTL  time.Duration `yaml:"cache_ttl"`
	CacheSize int           `yaml:"cache_size"`
	// FetchScripts also fetches up to MaxScripts external scripts of a
	// page from the page's own host (same SSRF rules, MaxScriptBytes
	// each), because ClickFix kits often keep the clipboard code there.
	// SkipUnsubscribe never fetches unsubscribe links (List-Unsubscribe,
	// or unsubscribe wording in the link text or path): their GET can have
	// an effect for somebody. SkipTokenURLs never fetches links that look
	// like they identify the recipient (the address in the URL, or a long
	// opaque token in the path or query): fetching one can confirm the
	// address or act on the recipient's behalf. Both default to true.
	SkipUnsubscribe bool `yaml:"skip_unsubscribe"`
	SkipTokenURLs   bool `yaml:"skip_token_urls"`
	// MaxFetchesPerMinute bounds page fetches across all messages (cache
	// hits are free); 0 means no bound. max_urls is the per-message bound.
	MaxFetchesPerMinute int   `yaml:"max_fetches_per_minute"`
	FetchScripts        bool  `yaml:"fetch_scripts"`
	MaxScripts          int   `yaml:"max_scripts"`
	MaxScriptBytes      int64 `yaml:"max_script_bytes"`

	LLM LLMConfig `yaml:"llm"`
}

// LLMConfig is the optional model judgement of a fetched page.
type LLMConfig struct {
	Enabled bool `yaml:"enabled"`
	// Backend is "openai" (any OpenAI-compatible chat completions API,
	// such as Ollama at http://host:11434/v1) or "fake" (keyword answers,
	// for tests and the lab). No API key is ever sent.
	Backend   string        `yaml:"backend"`
	BaseURL   string        `yaml:"base_url"`
	Model     string        `yaml:"model"`
	Timeout   time.Duration `yaml:"timeout"`
	MaxTokens int           `yaml:"max_tokens"`
	// MaxTextChars bounds the visible page text sent to the model.
	MaxTextChars int `yaml:"max_text_chars"`
	// MaxScore is what a "phishing" verdict at full confidence adds.
	MaxScore  int           `yaml:"max_score"`
	CacheSize int           `yaml:"cache_size"`
	CacheTTL  time.Duration `yaml:"cache_ttl"`
	// Prices in USD per million tokens, for the cost metric.
	PriceInput  float64 `yaml:"price_input"`
	PriceOutput float64 `yaml:"price_output"`
}

func DefaultConfig() Config {
	return Config{
		MaxURLs:             5,
		MaxPerHost:          2,
		FetchTimeout:        5 * time.Second,
		Budget:              8 * time.Second,
		MaxBytes:            1 << 20,
		MaxRedirects:        5,
		AllowedPorts:        []int{80, 443},
		UserAgent:           "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36",
		CacheTTL:            time.Hour,
		CacheSize:           5000,
		MaxScripts:          2,
		MaxScriptBytes:      256 << 10,
		SkipUnsubscribe:     true,
		SkipTokenURLs:       true,
		MaxFetchesPerMinute: 60,
		LLM: LLMConfig{
			Backend:      "fake",
			Model:        "page-judge",
			Timeout:      10 * time.Second,
			MaxTokens:    300,
			MaxTextChars: 4000,
			MaxScore:     4,
			CacheSize:    2000,
			CacheTTL:     24 * time.Hour,
		},
	}
}

// LoadConfig reads a YAML file over the defaults.
func LoadConfig(path string) (Config, error) {
	c := DefaultConfig()
	data, err := os.ReadFile(path)
	if err != nil {
		return c, err
	}
	if err := yaml.Unmarshal(data, &c); err != nil {
		return c, fmt.Errorf("pagecheck config: %w", err)
	}
	return c, c.validate()
}

func (c *Config) validate() error {
	if c.MaxURLs < 1 || c.MaxURLs > 20 || c.MaxPerHost < 1 {
		return fmt.Errorf("pagecheck: max_urls must be 1 to 20 and max_per_host at least 1")
	}
	if c.FetchTimeout <= 0 || c.Budget <= 0 || c.MaxBytes <= 0 || c.MaxRedirects < 0 || c.MaxRedirects > 10 {
		return fmt.Errorf("pagecheck: timeouts and max_bytes must be positive, max_redirects 0 to 10")
	}
	if c.CacheTTL < 0 || c.CacheSize < 0 || c.MaxScripts < 0 || c.MaxScriptBytes <= 0 {
		return fmt.Errorf("pagecheck: cache and script limits must not be negative")
	}
	if c.MaxFetchesPerMinute < 0 {
		return fmt.Errorf("pagecheck: max_fetches_per_minute must not be negative")
	}
	if len(c.AllowedPorts) == 0 {
		return fmt.Errorf("pagecheck: allowed_ports is empty")
	}
	for _, p := range c.AllowedPorts {
		if p < 1 || p > 65535 {
			return fmt.Errorf("pagecheck: port %d", p)
		}
	}
	for _, s := range c.AllowPrivateCIDRs {
		if _, err := netip.ParsePrefix(s); err != nil {
			return fmt.Errorf("pagecheck: allow_private_cidrs: %w", err)
		}
	}
	if c.LLM.Enabled {
		switch c.LLM.Backend {
		case "fake":
		case "openai":
			u, err := url.Parse(c.LLM.BaseURL)
			if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") || c.LLM.Model == "" {
				return fmt.Errorf("pagecheck: llm: base_url must be an http(s) URL and model set")
			}
		default:
			return fmt.Errorf("pagecheck: llm: backend %q: use openai or fake", c.LLM.Backend)
		}
		if c.LLM.MaxScore < 0 || c.LLM.MaxScore > 6 || c.LLM.MaxTextChars <= 0 || c.LLM.Timeout <= 0 {
			return fmt.Errorf("pagecheck: llm: max_score 0 to 6, max_text_chars and timeout positive")
		}
	}
	return nil
}
