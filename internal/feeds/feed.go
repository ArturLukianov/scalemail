package feeds

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

// Feed is one source of indicators. An adapter for a new feed implements it
// in one small file and registers a constructor with Register.
type Feed interface {
	Name() string
	// Source says where the data comes from and how to ask for it.
	Source() Source
	// Parse reads the downloaded data and calls add for each indicator. It
	// returns an error if the data is not in the feed's format; single bad
	// lines are skipped.
	Parse(r io.Reader, add func(Indicator)) error
}

// Source is where a feed's data comes from: an HTTP(S) URL or a local file.
type Source struct {
	URL    string      // download URL; may contain a secret, never log it
	Path   string      // local file instead of a URL
	Header http.Header // extra request headers; may contain a secret
	// Display is the location shown in logs and the API, without secrets.
	Display string
	// Secrets are strings to cut out of error messages (keys in the URL).
	Secrets []string
	// MinInterval is the shortest refresh interval the provider allows.
	MinInterval time.Duration
}

// FeedConfig is one entry of the ioc plugin's "feeds" list. In YAML it is
// either an adapter name ("urlhaus") or a mapping with these fields.
type FeedConfig struct {
	// Name is shown in findings and the API and names the cache file.
	// Defaults to Type.
	Name string `yaml:"name"`
	// Type is the adapter: urlhaus, threatfox, openphish, plainlist.
	// Defaults to Name.
	Type string `yaml:"type"`
	// URL replaces the adapter's default URL. "{key}" is replaced by the key.
	URL string `yaml:"url"`
	// Path reads a local file instead of a URL (plainlist).
	Path string `yaml:"path"`
	// Refresh overrides the plugin's refresh interval for this feed.
	Refresh time.Duration `yaml:"refresh"`
	// KeyEnv and KeyFile override where an adapter that needs a key reads
	// it. The key itself is never written in the configuration.
	KeyEnv  string `yaml:"key_env"`
	KeyFile string `yaml:"key_file"`
	// Indicator forces the kind of every entry of a plainlist (url, domain,
	// ip, sha256). Empty means: detect per line.
	Indicator string `yaml:"indicator"`
	// Threat is the threat type reported for plainlist entries.
	Threat string `yaml:"threat"`
}

// UnmarshalYAML accepts a bare adapter name as well as a mapping.
func (c *FeedConfig) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		c.Name, c.Type = n.Value, n.Value
		return nil
	}
	type plain FeedConfig
	return n.Decode((*plain)(c))
}

func (c FeedConfig) normalized() FeedConfig {
	if c.Type == "" {
		c.Type = c.Name
	}
	if c.Name == "" {
		c.Name = c.Type
	}
	return c
}

// Factory builds a feed from its configuration entry.
type Factory func(c FeedConfig) (Feed, error)

var (
	regMu    sync.RWMutex
	adapters = map[string]Factory{}
)

// Register makes an adapter available under a type name. It panics on a
// duplicate, which is a programming error.
func Register(typ string, f Factory) {
	regMu.Lock()
	defer regMu.Unlock()
	if _, dup := adapters[typ]; dup {
		panic("feeds: adapter " + typ + " registered twice")
	}
	adapters[typ] = f
}

// Adapters lists the registered adapter types.
func Adapters() []string {
	regMu.RLock()
	defer regMu.RUnlock()
	out := make([]string, 0, len(adapters))
	for t := range adapters {
		out = append(out, t)
	}
	sort.Strings(out)
	return out
}

// New builds the feed for a configuration entry.
func New(c FeedConfig) (Feed, error) {
	c = c.normalized()
	regMu.RLock()
	f, ok := adapters[c.Type]
	regMu.RUnlock()
	if !ok {
		return nil, fmt.Errorf("feeds: unknown feed type %q (have %v)", c.Type, Adapters())
	}
	return f(c)
}

// ErrNoKey means a feed needs an API key that is not configured.
var ErrNoKey = errors.New("auth key not configured")

// getenv is replaced in tests.
var getenv = os.Getenv

var keyPattern = regexp.MustCompile(`^[A-Za-z0-9_\-]{8,128}$`)

// lookupKey reads a key from the configured file or environment variable,
// falling back to the given variables in order.
func lookupKey(c FeedConfig, envs ...string) (string, error) {
	var key string
	switch {
	case c.KeyFile != "":
		data, err := os.ReadFile(c.KeyFile)
		if err != nil {
			return "", fmt.Errorf("key file: %w", err)
		}
		key = strings.TrimSpace(string(data))
	default:
		if c.KeyEnv != "" {
			envs = []string{c.KeyEnv}
		}
		for _, e := range envs {
			if key = strings.TrimSpace(getenv(e)); key != "" {
				break
			}
		}
	}
	if key == "" {
		return "", fmt.Errorf("%w: set %s", ErrNoKey, strings.Join(envs, " or "))
	}
	// The key goes into the URL path, so it must not carry path syntax.
	if !keyPattern.MatchString(key) {
		return "", errors.New("auth key has unexpected characters")
	}
	return key, nil
}

// abusechSource builds the source for an abuse.ch export. The key goes into
// the URL path, as abuse.ch documents, and into the Auth-Key header.
func abusechSource(c FeedConfig, defaultURL string, envs ...string) (Source, error) {
	tmpl := c.URL
	if tmpl == "" {
		tmpl = defaultURL
	}
	src := Source{Display: tmpl, MinInterval: 5 * time.Minute}
	if c.Path != "" {
		src.Path, src.Display = c.Path, c.Path
		return src, nil
	}
	key, err := lookupKey(c, envs...)
	if err != nil {
		return src, err
	}
	src.URL = strings.ReplaceAll(tmpl, "{key}", key)
	src.Header = http.Header{"Auth-Key": {key}}
	src.Secrets = []string{key}
	return src, nil
}

// plainSource is a source with a fixed URL or a local file and no secret.
func plainSource(c FeedConfig, defaultURL string) (Source, error) {
	switch {
	case c.Path != "":
		return Source{Path: c.Path, Display: c.Path}, nil
	case c.URL != "":
		return Source{URL: c.URL, Display: c.URL}, nil
	case defaultURL != "":
		return Source{URL: defaultURL, Display: defaultURL}, nil
	}
	return Source{}, errors.New("url or path is required")
}

// simpleFeed is a Feed made of a name, a source and a parse function; most
// adapters need nothing more.
type simpleFeed struct {
	name  string
	src   Source
	parse func(r io.Reader, add func(Indicator)) error
}

func (f *simpleFeed) Name() string                                 { return f.name }
func (f *simpleFeed) Source() Source                               { return f.src }
func (f *simpleFeed) Parse(r io.Reader, add func(Indicator)) error { return f.parse(r, add) }

// redact removes secrets from an error message.
func redact(s string, secrets []string) string {
	for _, sec := range secrets {
		if sec != "" {
			s = strings.ReplaceAll(s, sec, "REDACTED")
		}
	}
	return s
}
