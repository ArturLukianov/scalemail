// Package blocklist keeps the list of blocked sender addresses and domains
// (docs/architecture.md, "Blocklist"): validation, the in-memory snapshot
// the blocklist plugin matches against, and the service that edits the list,
// reloads it and counts hits.
//
// It is a blocklist only: a match can reject or quarantine a message, never
// lower a score or let mail through.
package blocklist

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"

	"scalemail/internal/core"
	"scalemail/internal/orgctx"
	"scalemail/internal/plugins/normalize"
)

// Kinds of entries.
const (
	KindAddress = "address"
	KindDomain  = "domain"
)

// Actions of entries.
const (
	ActionReject     = "reject"
	ActionQuarantine = "quarantine"
)

// Sources of entries.
const (
	SourceConsole = "console" // added in the console or through the API
	SourceConfig  = "config"  // the configuration file's blocklist: block, read-only
)

const (
	// MaxEntries bounds the list. The whole list sits in memory on every
	// gateway instance and is read again every reload.
	MaxEntries = 10000
	// MaxNoteRunes bounds the note of one entry.
	MaxNoteRunes = 300
	// MaxValueBytes bounds a value before it is parsed.
	MaxValueBytes = 320
)

// ValueError says why a value cannot be an entry. Its text is meant for the
// person who typed the value.
type ValueError struct{ Msg string }

func (e *ValueError) Error() string { return e.Msg }

func invalid(format string, a ...any) error { return &ValueError{Msg: fmt.Sprintf(format, a...)} }

// IsValueError reports whether err is a *ValueError.
func IsValueError(err error) bool {
	var ve *ValueError
	return errors.As(err, &ve)
}

// ParseValue validates raw as an entry of kind (KindAddress, KindDomain, or
// "" to decide from the value: with an "@" after the first character it is
// an address) and returns the kind and the canonical value: lower case,
// domain in ASCII (punycode), as normalize.Email and normalize.Domain give
// it for addresses in messages. Pasted forms are accepted: "<a@b.test>",
// "@b.test" and "*.b.test" for the domain b.test.
func ParseValue(kind, raw string) (string, string, error) {
	if len(raw) > MaxValueBytes {
		return "", "", invalid("longer than %d bytes", MaxValueBytes)
	}
	s := strings.Trim(orgctx.Line(raw), "<> ")
	s = strings.TrimPrefix(strings.TrimPrefix(s, "mailto:"), "MAILTO:")
	if s == "" {
		return "", "", invalid("the value is empty")
	}
	if kind == "" {
		kind = KindDomain
		if strings.LastIndexByte(s, '@') > 0 {
			kind = KindAddress
		}
	}
	switch kind {
	case KindAddress:
		a, err := orgctx.Address(s)
		if err != nil {
			return "", "", invalid("%q: %v", clip(s), err)
		}
		_, ascii, _, ok := normalize.Email(a)
		if !ok {
			return "", "", invalid("%q is not an e-mail address", clip(s))
		}
		return KindAddress, ascii, nil
	case KindDomain:
		s = strings.TrimPrefix(strings.TrimPrefix(s, "@"), "*.")
		if strings.Contains(s, "@") {
			return "", "", invalid("%q is an address, not a domain", clip(s))
		}
		d, err := orgctx.Domain(s, 253)
		if err != nil {
			return "", "", invalid("%q %v", clip(s), err)
		}
		if orgctx.IsPublicSuffix(d) {
			return "", "", invalid("%q is a public suffix, not the domain of one organisation", clip(s))
		}
		_, ascii, ok := normalize.Domain(d)
		if !ok {
			return "", "", invalid("%q is not a valid domain name", clip(s))
		}
		return KindDomain, ascii, nil
	}
	return "", "", invalid("kind must be address or domain")
}

// ParseAction returns the action, reject when empty.
func ParseAction(s string) (string, error) {
	switch s {
	case "", ActionReject:
		return ActionReject, nil
	case ActionQuarantine:
		return ActionQuarantine, nil
	}
	return "", invalid("action must be reject or quarantine")
}

// CleanNote cleans and bounds a note.
func CleanNote(s string) (string, error) {
	s = orgctx.Line(s)
	if n := utf8.RuneCountInString(s); n > MaxNoteRunes {
		return "", invalid("the note has %d characters, at most %d", n, MaxNoteRunes)
	}
	return s, nil
}

// Display is the value as people read it: the domain in Unicode.
func Display(kind, value string) string {
	if !strings.Contains(value, "xn--") {
		return value
	}
	if kind == KindAddress {
		if c, _, _, ok := normalize.Email(value); ok {
			return c
		}
		return value
	}
	if u, _, ok := normalize.Domain(value); ok {
		return u
	}
	return value
}

// Conflict is a value that touches the organisation's own or listed
// domains. Forceable is false for own domains, which are never blocked.
type Conflict struct {
	Msg       string
	Forceable bool
}

func (c *Conflict) Error() string { return c.Msg }

// OrgConflict checks an entry against the company context. Own domains
// (and addresses in them) are refused: blocking them stops the
// organisation's own mail. A domain entry that covers, or lies under, a
// trusted, partner or service domain is almost always a mistake and needs
// force. An address at a partner is not: blocking one compromised mailbox
// is the normal use.
func OrgConflict(kind, value string, org *core.OrgContext) *Conflict {
	if org == nil {
		return nil
	}
	d := value
	if kind == KindAddress {
		d = value[strings.LastIndexByte(value, '@')+1:]
	}
	if o, ok := related(d, org.Domains, kind == KindDomain); ok {
		return &Conflict{Msg: fmt.Sprintf("Blocking %s would stop mail from the own domain %s; own domains cannot be blocked", Display(kind, value), o)}
	}
	if kind != KindDomain {
		return nil
	}
	// Messages start with a word, not the value: the console capitalises
	// the first letter of a server message.
	shown := Display(kind, value)
	if o, ok := related(d, org.TrustedDomains, true); ok {
		return &Conflict{Msg: fmt.Sprintf("Blocking %s would also block the trusted domain %s; this is almost always a mistake", shown, o), Forceable: true}
	}
	for _, p := range org.Partners {
		if o, ok := related(d, p.Domains, true); ok {
			return &Conflict{Msg: fmt.Sprintf("Blocking %s would also block %s of the partner %s; this is almost always a mistake", shown, o, p.Name), Forceable: true}
		}
	}
	for _, sv := range org.Services {
		if o, ok := related(d, sv.Domains, true); ok {
			return &Conflict{Msg: fmt.Sprintf("Blocking %s would also block %s of the service %s; this is almost always a mistake", shown, o, sv.Name), Forceable: true}
		}
	}
	return nil
}

// related reports whether d (ASCII) is one of list or under one, or, with
// parents, one of list lies under d (blocking d would block it).
func related(d string, list []string, parents bool) (string, bool) {
	for _, o := range list {
		_, a, ok := normalize.Domain(o)
		if !ok {
			continue
		}
		if d == a || strings.HasSuffix(d, "."+a) || (parents && strings.HasSuffix(a, "."+d)) {
			return o, true
		}
	}
	return "", false
}

func clip(s string) string {
	if utf8.RuneCountInString(s) <= 80 {
		return s
	}
	return string([]rune(s)[:80]) + "..."
}
