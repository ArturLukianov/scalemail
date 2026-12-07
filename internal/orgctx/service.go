package orgctx

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"scalemail/internal/core"
)

// Sources of the value in force.
const (
	SourceConfig = "config" // the configuration file
	SourceEdited = "edited" // stored from the console
)

// Store keeps the edited value. Load reports ok=false when the value in
// force is the configuration file's (nothing stored, or reset since).
type Store interface {
	LoadOrgContext(ctx context.Context) (data []byte, at time.Time, ok bool, err error)
	SaveOrgContext(ctx context.Context, data []byte, summary string) (time.Time, error)
	ResetOrgContext(ctx context.Context, summary string) (time.Time, error)
}

// State is the value in force and where it comes from.
type State struct {
	Context   *core.OrgContext
	Source    string
	UpdatedAt time.Time // zero for the configuration file's value
	Config    *core.OrgContext
}

// Service holds the value in force. Current is lock-free, for the
// pipeline's hot path; changes are serialised.
type Service struct {
	cur            atomic.Pointer[State]
	mu             sync.Mutex
	config         *core.OrgContext
	defaultDomains []string
	store          Store
	log            *slog.Logger
}

// NewService starts from the stored value when there is a valid one, else
// from cfg, which must be normalized already (config.Parse does that).
// defaultDomains fill an edited value that names no domains, as the local
// domains fill the configuration file's. store may be nil: edits then last
// until the process ends.
func NewService(ctx context.Context, cfg core.OrgContext, defaultDomains []string, store Store, log *slog.Logger) (*Service, error) {
	if log == nil {
		log = slog.Default()
	}
	s := &Service{config: &cfg, defaultDomains: slices.Clone(defaultDomains), store: store, log: log}
	st := &State{Context: s.config, Source: SourceConfig, Config: s.config}
	if store != nil {
		data, at, ok, err := store.LoadOrgContext(ctx)
		if err != nil {
			return nil, fmt.Errorf("company context: %w", err)
		}
		if ok {
			var stored core.OrgContext
			err := json.Unmarshal(data, &stored)
			if err == nil {
				stored, err = Normalize(stored)
			}
			if err != nil {
				// Limits may have become stricter since it was stored.
				log.Warn("stored company context is not valid any more; using the configuration file's", "error", err)
			} else {
				st = &State{Context: &stored, Source: SourceEdited, UpdatedAt: at, Config: s.config}
			}
		}
	}
	s.cur.Store(st)
	log.Info("company context", "source", st.Source, "revision", st.Context.Revision, "summary", Describe(st.Context))
	return s, nil
}

// Current is the context for the next message. Never nil.
func (s *Service) Current() *core.OrgContext { return s.cur.Load().Context }

func (s *Service) State() State { return *s.cur.Load() }

// Update validates in and makes it the value in force. A *ValidationError
// says what is wrong with it.
func (s *Service) Update(ctx context.Context, in core.OrgContext) (State, error) {
	if blank(in.Domains) {
		in.Domains = slices.Clone(s.defaultDomains)
	}
	n, err := Normalize(in)
	if err != nil {
		return State{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cur.Load()
	summary := Diff(old.Context, &n)
	at := time.Now().UTC()
	if s.store != nil {
		data, err := json.Marshal(n)
		if err != nil {
			return State{}, err
		}
		if at, err = s.store.SaveOrgContext(ctx, data, summary); err != nil {
			return State{}, fmt.Errorf("company context: %w", err)
		}
	}
	st := &State{Context: &n, Source: SourceEdited, UpdatedAt: at, Config: s.config}
	s.cur.Store(st)
	s.log.Info("company context changed", "action", "update", "source", SourceEdited,
		"revision", n.Revision, "previous_revision", old.Context.Revision, "changes", summary)
	return *st, nil
}

// Reset makes the configuration file's value the one in force again.
func (s *Service) Reset(ctx context.Context) (State, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	old := s.cur.Load()
	summary := "reset to the configuration file: " + Diff(old.Context, s.config)
	if s.store != nil {
		if _, err := s.store.ResetOrgContext(ctx, summary); err != nil {
			return State{}, fmt.Errorf("company context: %w", err)
		}
	}
	st := &State{Context: s.config, Source: SourceConfig, Config: s.config}
	s.cur.Store(st)
	s.log.Info("company context changed", "action", "reset", "source", SourceConfig,
		"revision", s.config.Revision, "previous_revision", old.Context.Revision, "changes", summary)
	return *st, nil
}

// IsValidation reports whether err is a validation error, and returns it.
func IsValidation(err error) (*ValidationError, bool) {
	var ve *ValidationError
	ok := errors.As(err, &ve)
	return ve, ok
}

// Describe sums a context up in one line for the log: counts, not text.
func Describe(o *core.OrgContext) string {
	if o.IsEmpty() {
		return "empty"
	}
	return fmt.Sprintf("%d domains, %d people, %d partners, %d services, %d procedures, notes %d characters, %d trusted domains",
		len(o.Domains), len(o.People), len(o.Partners), len(o.Services), len(o.Procedures), len([]rune(o.Notes)), len(o.TrustedDomains))
}

// Diff says what changed from a to b for the log: which parts, how many
// entries, and the domains added or removed (domains are no secret, the
// free text may be long and is left out).
func Diff(a, b *core.OrgContext) string {
	if a == nil {
		a = &core.OrgContext{}
	}
	if b == nil {
		b = &core.OrgContext{}
	}
	var parts []string
	if a.Name != b.Name {
		parts = append(parts, "name changed")
	}
	if added, removed := setDiff(a.Domains, b.Domains); len(added)+len(removed) > 0 {
		p := "domains"
		for _, d := range added {
			p += " +" + d
		}
		for _, d := range removed {
			p += " -" + d
		}
		parts = append(parts, p)
	}
	if added, removed := setDiff(a.TrustedDomains, b.TrustedDomains); len(added)+len(removed) > 0 {
		p := "trusted domains"
		for _, d := range added {
			p += " +" + d
		}
		for _, d := range removed {
			p += " -" + d
		}
		parts = append(parts, p)
	}
	list := func(name string, x, y any, nx, ny int) {
		if reflect.DeepEqual(x, y) || (nx == 0 && ny == 0) {
			return
		}
		if nx == ny {
			parts = append(parts, fmt.Sprintf("%s edited (%d)", name, ny))
		} else {
			parts = append(parts, fmt.Sprintf("%s %d -> %d", name, nx, ny))
		}
	}
	list("people", a.People, b.People, len(a.People), len(b.People))
	list("partners", a.Partners, b.Partners, len(a.Partners), len(b.Partners))
	list("services", a.Services, b.Services, len(a.Services), len(b.Services))
	list("procedures", a.Procedures, b.Procedures, len(a.Procedures), len(b.Procedures))
	if a.Notes != b.Notes {
		parts = append(parts, "notes changed")
	}
	if len(parts) == 0 {
		return "no change"
	}
	return strings.Join(parts, ", ")
}

func setDiff(a, b []string) (added, removed []string) {
	for _, d := range b {
		if !slices.Contains(a, d) {
			added = append(added, d)
		}
	}
	for _, d := range a {
		if !slices.Contains(b, d) {
			removed = append(removed, d)
		}
	}
	return added, removed
}
