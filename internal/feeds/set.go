package feeds

import (
	"strings"
)

// Set is the parsed content of one feed. It is immutable once built, so
// readers need no lock; a refresh builds a new Set and swaps the pointer.
type Set struct {
	keys  [numKinds]map[string]uint32 // canonical value -> index into metas
	metas []Meta
}

func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	n := 0
	for _, m := range s.keys {
		n += len(m)
	}
	return n
}

// Count returns the number of indicators of one kind.
func (s *Set) Count(k Kind) int {
	if s == nil {
		return 0
	}
	return len(s.keys[k])
}

// Get looks up a canonical value.
func (s *Set) Get(k Kind, canonical string) (Meta, bool) {
	if s == nil || s.keys[k] == nil {
		return Meta{}, false
	}
	i, ok := s.keys[k][canonical]
	if !ok {
		return Meta{}, false
	}
	return s.metas[i], true
}

// Builder collects indicators into a Set.
type Builder struct {
	set     Set
	metaIdx map[Meta]uint32
	allow   allowList
	// Skipped counts indicators that were dropped: unparsable, or domains
	// that are public suffixes or shared hosting.
	Skipped int
}

func NewBuilder(allow allowList) *Builder {
	b := &Builder{metaIdx: map[Meta]uint32{}, allow: allow}
	for k := range b.set.keys {
		b.set.keys[k] = map[string]uint32{}
	}
	return b
}

// Add canonicalizes and stores one indicator. The first entry for a value
// wins.
func (b *Builder) Add(in Indicator) {
	if len(in.Value) > maxIndicatorLen || in.Kind >= numKinds {
		b.Skipped++
		return
	}
	key, ok := canon(in.Kind, in.Value)
	if !ok {
		b.Skipped++
		return
	}
	if in.Kind == KindDomain {
		if isIP(key) {
			in.Kind = KindIP
		} else if isPublicSuffix(key) || b.allow.has(key) {
			// An entry for "github.io" or "com" would flag half the web.
			b.Skipped++
			return
		}
	}
	m := b.set.keys[in.Kind]
	if _, dup := m[key]; dup {
		return
	}
	meta := Meta{Threat: in.Threat, Malware: in.Malware}
	if !in.FirstSeen.IsZero() {
		meta.FirstSeen = int32(in.FirstSeen.Unix() / 86400)
	}
	idx, ok := b.metaIdx[meta]
	if !ok {
		// Clone: parsers hand out substrings of whole lines (encoding/csv
		// shares one string per record), which would pin the line.
		meta.Threat = strings.Clone(meta.Threat)
		meta.Malware = strings.Clone(meta.Malware)
		idx = uint32(len(b.set.metas))
		b.set.metas = append(b.set.metas, meta)
		b.metaIdx[meta] = idx
	}
	m[strings.Clone(key)] = idx
}

func (b *Builder) Len() int { return b.set.Len() }

// Set returns the built set. The builder must not be used afterwards.
func (b *Builder) Set() *Set {
	s := b.set
	b.metaIdx = nil
	return &s
}
