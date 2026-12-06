package feeds

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// Options configure a Manager. Zero values mean the defaults.
type Options struct {
	CacheDir string        // required for URL feeds
	Refresh  time.Duration // default 1h
	Timeout  time.Duration // per download, default 2m
	MaxBytes int64         // per download, default 256 MiB
	// SharedHosting adds domains to the built-in shared hosting list.
	SharedHosting []string
	Logger        *slog.Logger
	Client        *http.Client // tests
}

const (
	defaultRefresh  = time.Hour
	defaultTimeout  = 2 * time.Minute
	defaultMaxBytes = 256 << 20
	minURLInterval  = time.Minute
	minFileInterval = time.Second
	maxRetryDelay   = 10 * time.Minute
)

// State is what the API shows about one feed.
type State struct {
	Name        string         `json:"name"`
	Type        string         `json:"type"`
	URL         string         `json:"url,omitempty"` // without secrets
	Indicators  int            `json:"indicators"`
	ByKind      map[string]int `json:"by_kind,omitempty"`
	LastSuccess time.Time      `json:"last_success,omitzero"` // last download or 304
	LastUpdate  time.Time      `json:"last_update,omitzero"`  // when the data in use was fetched
	LastAttempt time.Time      `json:"last_attempt,omitzero"`
	LastError   string         `json:"last_error,omitempty"` // empty after a success
	Matches     int64          `json:"matches"`              // findings since start
	Disabled    bool           `json:"disabled,omitempty"`   // configuration error, e.g. no key
}

// StateProvider is implemented by whatever owns feeds (the Manager and the
// ioc plugin). The store or API calls it to show feed state.
type StateProvider interface {
	FeedStates() []State
}

// Hit is a lookup result.
type Hit struct {
	Feed      string
	Kind      Kind
	Indicator string // the canonical feed entry that matched
	Meta      Meta
}

// Manager owns a list of feeds: it loads their caches, refreshes them in the
// background and answers lookups. All methods are safe for concurrent use.
type Manager struct {
	opts   Options
	log    *slog.Logger
	client *http.Client
	allow  allowList
	feeds  []*feedState

	startOnce sync.Once
	cancel    context.CancelFunc
	wg        sync.WaitGroup
}

type feedState struct {
	cfg      FeedConfig
	feed     Feed // nil if the configuration is unusable
	src      Source
	interval time.Duration
	set      atomic.Pointer[Set]
	matches  atomic.Int64

	refreshMu sync.Mutex // one refresh of this feed at a time

	mu          sync.Mutex // guards the fields below
	meta        *cacheMeta // current cache entry, URL feeds
	fileMod     time.Time  // mtime and size of a local file when last read
	fileSize    int64
	lastSuccess time.Time
	lastUpdate  time.Time
	lastAttempt time.Time
	lastErr     string
	disabled    bool
}

// NewManager builds the feeds and loads what the cache holds. It does not
// touch the network; call Start for that. A feed whose configuration cannot
// work (missing key) is kept, disabled, with its error in the state.
func NewManager(cfgs []FeedConfig, opts Options) (*Manager, error) {
	if opts.Refresh <= 0 {
		opts.Refresh = defaultRefresh
	}
	if opts.Timeout <= 0 {
		opts.Timeout = defaultTimeout
	}
	if opts.MaxBytes <= 0 {
		opts.MaxBytes = defaultMaxBytes
	}
	m := &Manager{
		opts:   opts,
		log:    opts.Logger,
		client: opts.Client,
		allow:  newAllowList(opts.SharedHosting),
	}
	if m.log == nil {
		m.log = slog.Default()
	}
	if m.client == nil {
		m.client = newHTTPClient()
	}
	seen := map[string]bool{}
	needCache := false
	for _, c := range cfgs {
		c = c.normalized()
		if err := checkFeedName(c.Name); err != nil {
			return nil, err
		}
		if seen[c.Name] {
			return nil, fmt.Errorf("feed %s is listed twice", c.Name)
		}
		seen[c.Name] = true
		fs := &feedState{cfg: c}
		feed, err := New(c)
		if feed != nil {
			fs.src = feed.Source()
		}
		if err != nil {
			if !errors.Is(err, ErrNoKey) {
				return nil, fmt.Errorf("feed %s: %w", c.Name, err)
			}
			fs.disabled, fs.lastErr = true, err.Error()
			m.log.Warn("feed disabled", "feed", c.Name, "error", err)
			m.feeds = append(m.feeds, fs)
			continue
		}
		fs.feed = feed
		fs.interval = c.Refresh
		if fs.interval <= 0 {
			fs.interval = opts.Refresh
		}
		floor := max(fs.src.MinInterval, minURLInterval)
		if fs.src.Path != "" {
			floor = max(fs.src.MinInterval, minFileInterval)
		} else {
			needCache = true
		}
		fs.interval = max(fs.interval, floor)
		m.feeds = append(m.feeds, fs)
	}
	if needCache {
		if opts.CacheDir == "" {
			return nil, errors.New("feeds: cache_dir is required for downloaded feeds")
		}
		if err := os.MkdirAll(opts.CacheDir, 0o700); err != nil {
			return nil, fmt.Errorf("feeds: cache dir: %w", err)
		}
	}
	for _, fs := range m.feeds {
		if fs.feed == nil {
			continue
		}
		if fs.src.Path != "" {
			// Local files are cheap to read: load them now so the first
			// message already sees them.
			m.refreshFile(fs)
			continue
		}
		m.loadCache(fs)
	}
	return m, nil
}

// loadCache reads the last good download of a feed. A missing or corrupt
// cache leaves the feed empty; the first refresh fills it.
func (m *Manager) loadCache(fs *feedState) {
	meta, err := readMeta(m.opts.CacheDir, fs.cfg.Name)
	if errors.Is(err, os.ErrNotExist) {
		return
	}
	if err == nil {
		var f *os.File
		if f, err = openData(m.opts.CacheDir, meta); err == nil {
			var b *Builder
			b, err = parseFile(f, meta.Size, m.opts.MaxBytes, fs.feed, m.allow)
			f.Close()
			if err == nil {
				fs.set.Store(b.Set())
				fs.mu.Lock()
				fs.meta = meta
				fs.lastSuccess, fs.lastUpdate = meta.CheckedAt, meta.FetchedAt
				fs.mu.Unlock()
				m.log.Info("feed loaded from cache", "feed", fs.cfg.Name, "indicators", b.Len(), "fetched", meta.FetchedAt)
				return
			}
		}
	}
	m.log.Warn("feed cache unusable, will download again", "feed", fs.cfg.Name, "error", err)
	fs.mu.Lock()
	fs.lastErr = "cache: " + err.Error()
	fs.mu.Unlock()
}

// Start launches one refresh loop per usable feed. Feeds whose cache is
// older than their interval are refreshed at once.
func (m *Manager) Start() {
	m.startOnce.Do(func() {
		ctx, cancel := context.WithCancel(context.Background())
		m.cancel = cancel
		for _, fs := range m.feeds {
			if fs.feed == nil {
				continue
			}
			m.wg.Add(1)
			go m.loop(ctx, fs)
		}
	})
}

// Close stops the refresh loops and waits for them.
func (m *Manager) Close() error {
	if m.cancel != nil {
		m.cancel()
	}
	m.wg.Wait()
	return nil
}

func (m *Manager) loop(ctx context.Context, fs *feedState) {
	defer m.wg.Done()
	fs.mu.Lock()
	next := time.Now()
	if fs.meta != nil {
		next = fs.meta.CheckedAt.Add(fs.interval)
	}
	if fs.src.Path != "" {
		next = time.Now().Add(fs.interval)
	}
	fs.mu.Unlock()
	timer := time.NewTimer(time.Until(next))
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		}
		delay := fs.interval
		if err := m.refresh(ctx, fs); err != nil && ctx.Err() == nil {
			delay = min(fs.interval, maxRetryDelay)
		}
		timer.Reset(delay)
	}
}

// Refresh refreshes one feed now. A failure keeps the previous data.
func (m *Manager) Refresh(ctx context.Context, name string) error {
	for _, fs := range m.feeds {
		if fs.cfg.Name == name {
			if fs.feed == nil {
				return errors.New(fs.lastErr)
			}
			return m.refresh(ctx, fs)
		}
	}
	return fmt.Errorf("no feed %q", name)
}

// RefreshAll refreshes every usable feed now and joins the errors.
func (m *Manager) RefreshAll(ctx context.Context) error {
	var errs []error
	for _, fs := range m.feeds {
		if fs.feed != nil {
			if err := m.refresh(ctx, fs); err != nil {
				errs = append(errs, fmt.Errorf("%s: %w", fs.cfg.Name, err))
			}
		}
	}
	return errors.Join(errs...)
}

func (m *Manager) refresh(ctx context.Context, fs *feedState) error {
	if fs.src.Path != "" {
		return m.refreshFile(fs)
	}
	return m.refreshURL(ctx, fs)
}

func (m *Manager) refreshURL(ctx context.Context, fs *feedState) error {
	fs.refreshMu.Lock()
	defer fs.refreshMu.Unlock()
	now := time.Now()
	fs.mu.Lock()
	prev := fs.meta
	fs.lastAttempt = now
	fs.mu.Unlock()

	ctx, cancel := context.WithTimeout(ctx, m.opts.Timeout)
	defer cancel()
	tmp, meta, err := download(ctx, m.client, fs.src, m.opts.CacheDir, m.opts.MaxBytes, prev)
	if errors.Is(err, errNotModified) {
		upd := *prev
		upd.CheckedAt = now
		if err := writeMeta(m.opts.CacheDir, fs.cfg.Name, &upd); err != nil {
			m.log.Warn("feed cache meta not written", "feed", fs.cfg.Name, "error", err)
		}
		fs.mu.Lock()
		fs.meta, fs.lastSuccess, fs.lastErr = &upd, now, ""
		fs.mu.Unlock()
		m.log.Debug("feed not modified", "feed", fs.cfg.Name)
		return nil
	}
	if err == nil {
		defer os.Remove(tmp) // no-op once committed
		var b *Builder
		if b, err = m.parseDownload(fs, tmp, meta.Size); err == nil {
			meta.FetchedAt, meta.CheckedAt = now, now
			if err = commitData(m.opts.CacheDir, fs.cfg.Name, tmp, meta, prev); err != nil {
				// The data is good; serve it even if the cache is not
				// updated, and keep the old meta so the next try downloads.
				m.log.Warn("feed cache not written", "feed", fs.cfg.Name, "error", err)
				meta = prev
			}
			fs.set.Store(b.Set())
			fs.mu.Lock()
			fs.meta, fs.lastSuccess, fs.lastUpdate, fs.lastErr = meta, now, now, ""
			fs.mu.Unlock()
			m.log.Info("feed updated", "feed", fs.cfg.Name, "indicators", b.Len(), "skipped", b.Skipped)
			return nil
		}
	}
	msg := redact(err.Error(), fs.src.Secrets)
	fs.mu.Lock()
	fs.lastErr = msg
	fs.mu.Unlock()
	m.log.Warn("feed refresh failed, keeping previous data", "feed", fs.cfg.Name, "url", fs.src.Display, "error", msg)
	return errors.New(msg)
}

func (m *Manager) parseDownload(fs *feedState, path string, size int64) (*Builder, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := parseFile(f, size, m.opts.MaxBytes, fs.feed, m.allow)
	if err != nil {
		return nil, fmt.Errorf("parse: %w", err)
	}
	// A downloaded feed with nothing in it is almost always an error page
	// served with status 200; keep the old data.
	if b.Len() == 0 {
		return nil, fmt.Errorf("parse: no indicators found (%d lines skipped)", b.Skipped)
	}
	return b, nil
}

// refreshFile re-reads a local file when its modification time or size has
// changed. An empty file is valid: the list may have been emptied on purpose.
func (m *Manager) refreshFile(fs *feedState) error {
	fs.refreshMu.Lock()
	defer fs.refreshMu.Unlock()
	now := time.Now()
	fs.mu.Lock()
	fs.lastAttempt = now
	fs.mu.Unlock()
	err := func() error {
		f, err := os.Open(fs.src.Path)
		if err != nil {
			return err
		}
		defer f.Close()
		st, err := f.Stat()
		if err != nil {
			return err
		}
		if st.Size() > m.opts.MaxBytes {
			return errTooLarge
		}
		fs.mu.Lock()
		same := fs.set.Load() != nil && st.ModTime().Equal(fs.fileMod) && st.Size() == fs.fileSize
		fs.mu.Unlock()
		if !same {
			b, err := parseFile(f, st.Size(), m.opts.MaxBytes, fs.feed, m.allow)
			if err != nil {
				return fmt.Errorf("parse: %w", err)
			}
			fs.set.Store(b.Set())
			fs.mu.Lock()
			fs.fileMod, fs.fileSize, fs.lastUpdate = st.ModTime(), st.Size(), now
			fs.mu.Unlock()
			m.log.Info("feed updated", "feed", fs.cfg.Name, "indicators", b.Len(), "skipped", b.Skipped)
		}
		return nil
	}()
	fs.mu.Lock()
	defer fs.mu.Unlock()
	if err != nil {
		fs.lastErr = err.Error()
		m.log.Warn("feed refresh failed, keeping previous data", "feed", fs.cfg.Name, "error", err)
		return err
	}
	fs.lastSuccess, fs.lastErr = now, ""
	return nil
}

// FeedStates implements StateProvider.
func (m *Manager) FeedStates() []State {
	out := make([]State, 0, len(m.feeds))
	for _, fs := range m.feeds {
		set := fs.set.Load()
		st := State{
			Name:       fs.cfg.Name,
			Type:       fs.cfg.Type,
			URL:        fs.src.Display,
			Indicators: set.Len(),
			Matches:    fs.matches.Load(),
		}
		if set != nil {
			st.ByKind = map[string]int{}
			for k := Kind(0); k < numKinds; k++ {
				if n := set.Count(k); n > 0 {
					st.ByKind[k.String()] = n
				}
			}
		}
		fs.mu.Lock()
		st.LastSuccess, st.LastUpdate, st.LastAttempt = fs.lastSuccess, fs.lastUpdate, fs.lastAttempt
		st.LastError, st.Disabled = fs.lastErr, fs.disabled
		fs.mu.Unlock()
		out = append(out, st)
	}
	return out
}

// Indicators is the total over all feeds.
func (m *Manager) Indicators() int {
	n := 0
	for _, fs := range m.feeds {
		n += fs.set.Load().Len()
	}
	return n
}

// RecordMatch counts a finding caused by a feed.
func (m *Manager) RecordMatch(feed string) {
	for _, fs := range m.feeds {
		if fs.cfg.Name == feed {
			fs.matches.Add(1)
			return
		}
	}
}

// Lookup finds an exact value of one kind in all feeds. The value is
// canonicalized first.
func (m *Manager) Lookup(k Kind, value string) []Hit {
	key, ok := canon(k, value)
	if !ok {
		return nil
	}
	if k == KindDomain && isIP(key) {
		k = KindIP
	}
	return m.lookupKey(k, key, nil)
}

func (m *Manager) lookupKey(k Kind, key string, hits []Hit) []Hit {
	for _, fs := range m.feeds {
		if meta, ok := fs.set.Load().Get(k, key); ok {
			hits = append(hits, Hit{Feed: fs.cfg.Name, Kind: k, Indicator: key, Meta: meta})
		}
	}
	return hits
}

// LookupDomain finds a host name or one of its parents down to the
// registrable domain. Public suffixes and shared hosting domains never
// match. An IP address is looked up as one.
func (m *Manager) LookupDomain(host string) []Hit {
	d, ok := CanonDomain(host)
	if !ok {
		if ip, isip := CanonIP(host); isip {
			return m.lookupKey(KindIP, ip, nil)
		}
		return nil
	}
	if isIP(d) {
		ip, _ := CanonIP(d)
		return m.lookupKey(KindIP, ip, nil)
	}
	var hits []Hit
	for _, c := range m.allow.domainCandidates(d) {
		hits = m.lookupKey(KindDomain, c, hits)
	}
	return hits
}
