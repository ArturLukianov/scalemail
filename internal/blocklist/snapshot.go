package blocklist

import (
	"strings"
	"time"

	"scalemail/internal/plugins/normalize"
	"scalemail/internal/store"
)

// Entry is one blocked address or domain.
type Entry = store.BlocklistEntry

// Expired reports whether e no longer matches at t.
func Expired(e *Entry, t time.Time) bool { return e.ExpiresAt != nil && !t.Before(*e.ExpiresAt) }

// Snapshot is the list at one moment, read-only and safe for concurrent
// use. Expired entries are kept and skipped at match time, so an expiry
// takes effect on time without a reload.
type Snapshot struct {
	addresses map[string]*Entry
	domains   map[string]*Entry
	size      int
}

func newSnapshot(entries []Entry) *Snapshot {
	s := &Snapshot{addresses: map[string]*Entry{}, domains: map[string]*Entry{}, size: len(entries)}
	for i := range entries {
		e := &entries[i]
		switch e.Kind {
		case KindAddress:
			s.addresses[e.Value] = e
		case KindDomain:
			s.domains[e.Value] = e
		}
	}
	return s
}

// Len is the number of entries, expired ones included.
func (s *Snapshot) Len() int {
	if s == nil {
		return 0
	}
	return s.size
}

// MatchAddress returns the active entries that cover addr (any case,
// Unicode or punycode domain): the address entry, and the domain entries
// for its domain and every parent domain. A domain entry matches whole
// labels only: evil.test covers mail.evil.test, not notevil.test.
func (s *Snapshot) MatchAddress(addr string, t time.Time) []*Entry {
	if s == nil || s.size == 0 {
		return nil
	}
	_, ascii, _, ok := normalize.Email(addr)
	if !ok {
		return nil
	}
	var out []*Entry
	if e := s.addresses[ascii]; e != nil && !Expired(e, t) {
		out = append(out, e)
	}
	return append(out, s.matchDomainASCII(ascii[strings.LastIndexByte(ascii, '@')+1:], t)...)
}

// MatchDomain returns the active domain entries that cover host.
func (s *Snapshot) MatchDomain(host string, t time.Time) []*Entry {
	if s == nil || s.size == 0 {
		return nil
	}
	_, ascii, ok := normalize.Domain(host)
	if !ok {
		return nil
	}
	return s.matchDomainASCII(ascii, t)
}

func (s *Snapshot) matchDomainASCII(d string, t time.Time) []*Entry {
	var out []*Entry
	for d != "" {
		if e := s.domains[d]; e != nil && !Expired(e, t) {
			out = append(out, e)
		}
		i := strings.IndexByte(d, '.')
		if i < 0 {
			break
		}
		d = d[i+1:]
	}
	return out
}
