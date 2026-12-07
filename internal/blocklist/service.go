package blocklist

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"scalemail/internal/core"
	"scalemail/internal/store"
)

var (
	ErrNotFound = store.ErrNotFound
	ErrReadOnly = errors.New("this entry comes from the configuration file and can only be changed there")
	ErrFull     = fmt.Errorf("the blocklist is full (at most %d entries)", MaxEntries)
)

// ExistsError is returned for a value that is already listed.
type ExistsError struct{ Entry Entry }

func (e *ExistsError) Error() string {
	return Display(e.Entry.Kind, e.Entry.Value) + " is already on the blocklist"
}

// Store is the part of the database the service needs; *store.DB.
type Store interface {
	AllBlocklist(ctx context.Context) ([]Entry, error)
	BlocklistFingerprint(ctx context.Context) (string, error)
	ListBlocklist(ctx context.Context, f store.BlocklistFilter) (store.BlocklistPage, error)
	GetBlocklist(ctx context.Context, id uint) (*Entry, error)
	FindBlocklist(ctx context.Context, kind string, values []string) (map[string]Entry, error)
	CreateBlocklist(ctx context.Context, entries []Entry, max int) error
	UpdateBlocklist(ctx context.Context, id uint, fn func(*Entry) error) (*Entry, error)
	DeleteBlocklist(ctx context.Context, id uint, check func(*Entry) error) (*Entry, error)
	AddBlocklistHits(ctx context.Context, hits map[uint]store.BlocklistHit) error
	SyncBlocklistConfig(ctx context.Context, entries []Entry, source string) (int, error)
}

// Service owns the list: it validates changes, keeps the snapshot the
// plugin reads (replaced after every change here and when a periodic check
// sees a change made by another instance), and counts hits in memory,
// writing them in batches.
type Service struct {
	store Store
	org   func() *core.OrgContext
	log   *slog.Logger
	now   func() time.Time
	max   int

	cur atomic.Pointer[Snapshot]

	reloadMu    sync.Mutex
	fingerprint string

	hitMu   sync.Mutex
	pending map[uint]store.BlocklistHit
}

// NewService makes the configuration file's entries (already parsed with
// ParseValue) the entries of source config, then loads the list. org gives
// the company context for the own-domain check; it may be nil.
func NewService(ctx context.Context, st Store, static []Entry, org func() *core.OrgContext, log *slog.Logger) (*Service, error) {
	if log == nil {
		log = slog.Default()
	}
	if org == nil {
		org = func() *core.OrgContext { return nil }
	}
	s := &Service{store: st, org: org, log: log, now: time.Now, max: MaxEntries, pending: map[uint]store.BlocklistHit{}}
	for i := range static {
		static[i].Source, static[i].CreatedBy = SourceConfig, "(config)"
	}
	n, err := st.SyncBlocklistConfig(ctx, static, SourceConfig)
	if err != nil {
		return nil, fmt.Errorf("blocklist: %w", err)
	}
	if err := s.Reload(ctx); err != nil {
		return nil, err
	}
	log.Info("blocklist", "entries", s.Snapshot().Len(), "from_config", len(static), "config_changes", n)
	return s, nil
}

// Snapshot is the list for the next message. Never nil once started.
func (s *Service) Snapshot() *Snapshot { return s.cur.Load() }

// Hit counts a match of entry id at t. It never touches the database.
func (s *Service) Hit(id uint, t time.Time) {
	s.hitMu.Lock()
	h := s.pending[id]
	h.Count++
	if t.After(h.Last) {
		h.Last = t
	}
	s.pending[id] = h
	s.hitMu.Unlock()
}

// Flush writes the counted hits. On failure they are kept for the next try.
func (s *Service) Flush(ctx context.Context) error {
	s.hitMu.Lock()
	batch := s.pending
	s.pending = map[uint]store.BlocklistHit{}
	s.hitMu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	if err := s.store.AddBlocklistHits(ctx, batch); err != nil {
		s.hitMu.Lock()
		for id, h := range batch {
			p := s.pending[id]
			p.Count += h.Count
			if h.Last.After(p.Last) {
				p.Last = h.Last
			}
			s.pending[id] = p
		}
		s.hitMu.Unlock()
		return err
	}
	return nil
}

// Reload reads the whole list and replaces the snapshot.
func (s *Service) Reload(ctx context.Context) error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	return s.reloadLocked(ctx)
}

func (s *Service) reloadLocked(ctx context.Context) error {
	fp, err := s.store.BlocklistFingerprint(ctx)
	if err != nil {
		return fmt.Errorf("blocklist: %w", err)
	}
	all, err := s.store.AllBlocklist(ctx)
	if err != nil {
		return fmt.Errorf("blocklist: %w", err)
	}
	s.cur.Store(newSnapshot(all))
	s.fingerprint = fp
	return nil
}

// Refresh reloads when the list changed in the database since the last
// load, for changes made by another gateway instance.
func (s *Service) Refresh(ctx context.Context) error {
	s.reloadMu.Lock()
	defer s.reloadMu.Unlock()
	fp, err := s.store.BlocklistFingerprint(ctx)
	if err != nil {
		return fmt.Errorf("blocklist: %w", err)
	}
	if fp == s.fingerprint {
		return nil
	}
	s.log.Info("blocklist changed in the database; reloading")
	return s.reloadLocked(ctx)
}

// Run refreshes the snapshot every reload and writes hits every flush
// until ctx ends, then writes the last hits.
func (s *Service) Run(ctx context.Context, reload, flush time.Duration) {
	rt, ft := time.NewTicker(reload), time.NewTicker(flush)
	defer rt.Stop()
	defer ft.Stop()
	for {
		select {
		case <-ctx.Done():
			fctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			if err := s.Flush(fctx); err != nil {
				s.log.Warn("blocklist: hits not written", "error", err)
			}
			cancel()
			return
		case <-rt.C:
			if err := s.Refresh(ctx); err != nil {
				s.log.Warn("blocklist: refresh failed; keeping the previous list", "error", err)
			}
		case <-ft.C:
			if err := s.Flush(ctx); err != nil {
				s.log.Warn("blocklist: hits not written; will retry", "error", err)
			}
		}
	}
}

// Input is an entry to add. Kind may be empty (decided from the value).
type Input struct {
	Kind      string
	Value     string
	Action    string
	Note      string
	ExpiresAt *time.Time
}

func (s *Service) prepare(in Input, force bool, by string) (Entry, error) {
	kind, value, err := ParseValue(in.Kind, in.Value)
	if err != nil {
		return Entry{}, err
	}
	action, err := ParseAction(in.Action)
	if err != nil {
		return Entry{}, err
	}
	note, err := CleanNote(in.Note)
	if err != nil {
		return Entry{}, err
	}
	if err := s.checkExpiry(in.ExpiresAt); err != nil {
		return Entry{}, err
	}
	if c := OrgConflict(kind, value, s.org()); c != nil && !(c.Forceable && force) {
		return Entry{}, c
	}
	return Entry{Kind: kind, Value: value, Action: action, Note: note, ExpiresAt: in.ExpiresAt, Source: SourceConsole, CreatedBy: by}, nil
}

func (s *Service) checkExpiry(t *time.Time) error {
	if t != nil && !t.After(s.now()) {
		return invalid("the expiry time is in the past")
	}
	return nil
}

// Add validates in and adds it. force accepts a domain that touches a
// trusted, partner or service domain (the caller checks who may force).
func (s *Service) Add(ctx context.Context, in Input, by string, force bool) (*Entry, error) {
	e, err := s.prepare(in, force, by)
	if err != nil {
		return nil, err
	}
	found, err := s.store.FindBlocklist(ctx, e.Kind, []string{e.Value})
	if err != nil {
		return nil, err
	}
	if cur, ok := found[e.Value]; ok {
		return nil, &ExistsError{Entry: cur}
	}
	list := []Entry{e}
	if err := s.create(ctx, list); err != nil {
		return nil, err
	}
	return &list[0], nil
}

func (s *Service) create(ctx context.Context, list []Entry) error {
	err := s.store.CreateBlocklist(ctx, list, s.max)
	switch {
	case errors.Is(err, store.ErrFull):
		return ErrFull
	case errors.Is(err, store.ErrExists):
		return &ExistsError{Entry: list[0]}
	case err != nil:
		return err
	}
	return s.Reload(ctx)
}

// MaxBulk bounds the values of one bulk request.
const MaxBulk = 1000

// Skip is a value of a bulk request that was not added, and why.
type Skip struct {
	Value string `json:"value"`
	Error string `json:"error"`
}

type BulkResult struct {
	Added   []Entry
	Skipped []Skip
}

// SplitValues splits a pasted list: one value per line, also separated by
// commas, semicolons or spaces; "#" starts a comment.
func SplitValues(text string) []string {
	var out []string
	for _, line := range strings.Split(text, "\n") {
		if i := strings.IndexByte(line, '#'); i >= 0 {
			line = line[:i]
		}
		out = append(out, strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ';' || r == ' ' || r == '\t' || r == '\r'
		})...)
	}
	return out
}

// AddMany adds every valid value of values with the action, note and expiry
// of in. Invalid, refused and already listed values are skipped with the
// reason; the valid ones are added together or, when the list would
// overflow, not at all (ErrFull).
func (s *Service) AddMany(ctx context.Context, values []string, in Input, by string, force bool) (BulkResult, error) {
	res := BulkResult{Added: []Entry{}, Skipped: []Skip{}}
	if len(values) > MaxBulk {
		return res, invalid("at most %d values at once", MaxBulk)
	}
	seen := map[string]bool{}
	var list []Entry
	for _, v := range values {
		in.Value = v
		e, err := s.prepare(in, force, by)
		if err != nil {
			res.Skipped = append(res.Skipped, Skip{Value: clip(v), Error: err.Error()})
			continue
		}
		key := e.Kind + "\x00" + e.Value
		if seen[key] {
			continue
		}
		seen[key] = true
		list = append(list, e)
	}
	for _, kind := range []string{KindAddress, KindDomain} {
		var vals []string
		for _, e := range list {
			if e.Kind == kind {
				vals = append(vals, e.Value)
			}
		}
		if len(vals) == 0 {
			continue
		}
		found, err := s.store.FindBlocklist(ctx, kind, vals)
		if err != nil {
			return res, err
		}
		kept := list[:0]
		for _, e := range list {
			if _, dup := found[e.Value]; dup && e.Kind == kind {
				res.Skipped = append(res.Skipped, Skip{Value: e.Value, Error: "already on the blocklist"})
				continue
			}
			kept = append(kept, e)
		}
		list = kept
	}
	if len(list) == 0 {
		return res, nil
	}
	if err := s.create(ctx, list); err != nil {
		return res, err
	}
	res.Added = list
	return res, nil
}

// Patch changes an entry. Nil fields stay; SetExpiry with a nil ExpiresAt
// removes the expiry.
type Patch struct {
	Action    *string
	Note      *string
	SetExpiry bool
	ExpiresAt *time.Time
}

// Update changes the action, note or expiry of a console entry and returns
// the entry before and after.
func (s *Service) Update(ctx context.Context, id uint, p Patch) (before, after *Entry, err error) {
	var action, note string
	if p.Action != nil {
		if action, err = ParseAction(*p.Action); err != nil {
			return nil, nil, err
		}
	}
	if p.Note != nil {
		if note, err = CleanNote(*p.Note); err != nil {
			return nil, nil, err
		}
	}
	if p.SetExpiry {
		if err := s.checkExpiry(p.ExpiresAt); err != nil {
			return nil, nil, err
		}
	}
	var old Entry
	after, err = s.store.UpdateBlocklist(ctx, id, func(e *Entry) error {
		if e.Source == SourceConfig {
			return ErrReadOnly
		}
		old = *e
		if p.Action != nil {
			e.Action = action
		}
		if p.Note != nil {
			e.Note = note
		}
		if p.SetExpiry {
			e.ExpiresAt = p.ExpiresAt
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return &old, after, s.Reload(ctx)
}

// Delete removes a console entry and returns it.
func (s *Service) Delete(ctx context.Context, id uint) (*Entry, error) {
	e, err := s.store.DeleteBlocklist(ctx, id, func(e *Entry) error {
		if e.Source == SourceConfig {
			return ErrReadOnly
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return e, s.Reload(ctx)
}

// List pages through the entries; hits counted but not yet written are
// included.
func (s *Service) List(ctx context.Context, f store.BlocklistFilter) (store.BlocklistPage, error) {
	page, err := s.store.ListBlocklist(ctx, f)
	if err != nil {
		return page, err
	}
	for i := range page.Items {
		s.withPending(&page.Items[i])
	}
	return page, nil
}

// Get returns one entry with its pending hits.
func (s *Service) Get(ctx context.Context, id uint) (*Entry, error) {
	e, err := s.store.GetBlocklist(ctx, id)
	if err != nil {
		return nil, err
	}
	s.withPending(e)
	return e, nil
}

// withPending adds the hits counted but not yet written to e.
func (s *Service) withPending(entries ...*Entry) {
	s.hitMu.Lock()
	defer s.hitMu.Unlock()
	for _, e := range entries {
		if h, ok := s.pending[e.ID]; ok {
			e.Hits += h.Count
			if e.LastHitAt == nil || h.Last.After(*e.LastHitAt) {
				t := h.Last
				e.LastHitAt = &t
			}
		}
	}
}

// Lookup returns the active entries that cover value, an address or a
// domain, from the snapshot.
func (s *Service) Lookup(value string) []Entry {
	value = strings.Trim(strings.TrimSpace(value), "<>")
	var m []*Entry
	if strings.LastIndexByte(value, '@') > 0 {
		m = s.Snapshot().MatchAddress(value, s.now())
	} else {
		m = s.Snapshot().MatchDomain(strings.TrimPrefix(value, "@"), s.now())
	}
	out := make([]Entry, 0, len(m))
	for _, e := range m {
		out = append(out, *e)
	}
	return out
}
