package heuristics

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"

	"scalemail/internal/core"
	"scalemail/internal/mailaddr"
	"scalemail/internal/plugins/normalize"
)

// view is one message as the rules see it. It is built per call and holds
// nothing between messages.
type view struct {
	ctx context.Context
	m   *core.Message
	err error // a context error seen inside a rule

	// Per-message caches of folded text, filled by the rules that need
	// them (see joined and textsFor).
	joinedCache map[string]joinedText
	textsCache  map[string][]textPiece
	subj        *string
}

func newView(ctx context.Context, m *core.Message) *view { return &view{ctx: ctx, m: m} }

func (v *view) of(t core.ArtifactType) []core.Artifact { return v.m.ArtifactsOf(t) }

// subject is the decoded Subject header. Encoded words in any charset
// the extractor knows (KOI8-R, windows-1251, GB18030, ...) are decoded, not
// only UTF-8 and Latin-1.
func (v *view) subject() string {
	if v.subj != nil {
		return *v.subj
	}
	s := v.m.Header().Get("Subject")
	if dec, err := wordDecoder.DecodeHeader(s); err == nil {
		s = dec
	}
	v.subj = &s
	return s
}

var wordDecoder = mailaddr.WordDecoder

// urlTarget is the URL as it will be followed: the extractor's effective
// form when it differs from what was written.
func urlTarget(a core.Artifact) string {
	if e := a.Attrs["effective"]; e != "" {
		return e
	}
	return a.Value
}

// urlHost returns the canonical (Unicode, lower-case) host of a url
// artifact, preferring what the normalizer computed.
func urlHost(a core.Artifact) string {
	if h := a.Attrs["host"]; h != "" {
		return h
	}
	_, _, h, ok := normalize.URL(urlTarget(a))
	if !ok {
		return ""
	}
	return h
}

// emailDomain returns the canonical domain of an email artifact.
func emailDomain(a core.Artifact) string {
	if d := a.Attrs["domain"]; d != "" {
		return d
	}
	_, _, d, ok := normalize.Email(a.Value)
	if !ok {
		return ""
	}
	return d
}

// domainName returns the canonical form of a domain artifact.
func domainName(a core.Artifact) string {
	if a.Normalized != "" {
		return a.Normalized
	}
	u, _, _ := normalize.Domain(a.Value)
	return u
}

func isIP(h string) bool {
	_, err := netip.ParseAddr(strings.Trim(h, "[]"))
	return err == nil
}

// orgDomain is the organisational (registrable) domain of a canonical host:
// the public suffix plus one label, by the Public Suffix List compiled into
// x/net. Names under a suffix the list does not know (the lab's .test)
// count the last label as the suffix. IP addresses are their own
// organisation.
func orgDomain(host string) string {
	u, a, ok := normalize.Domain(host)
	if !ok {
		return ""
	}
	if isIP(u) {
		return u
	}
	reg, err := publicsuffix.EffectiveTLDPlusOne(a)
	if err != nil {
		return u
	}
	// The list works on the ASCII form; give back the same labels in
	// Unicode so that skeletons can be compared.
	n := strings.Count(reg, ".") + 1
	labels := strings.Split(u, ".")
	if len(labels) < n {
		return u
	}
	return strings.Join(labels[len(labels)-n:], ".")
}

// knownSuffix says whether the last label of host is a top-level domain
// that a reader would take for one: listed in the Public Suffix List as
// ICANN-managed, or reserved for testing and documentation (RFC 2606).
func knownSuffix(host string) bool {
	_, a, ok := normalize.Domain(host)
	if !ok {
		return false
	}
	tld := a[strings.LastIndexByte(a, '.')+1:]
	switch tld {
	case "test", "example", "invalid", "localhost":
		return true
	}
	_, icann := publicsuffix.PublicSuffix(tld)
	return icann
}

// clean makes attacker-controlled text safe to put in evidence: control
// and format characters (including bidi overrides) become visible escapes,
// white space collapses, and the result is cut to at most n bytes on a
// character boundary.
func clean(s string, n int) string {
	var b strings.Builder
	for _, r := range s {
		if b.Len() > n+16 {
			break
		}
		switch {
		case unicode.IsSpace(r):
			b.WriteByte(' ')
		case unicode.IsControl(r) || unicode.Is(unicode.Cf, r):
			fmt.Fprintf(&b, "<U+%04X>", r)
		default:
			b.WriteRune(r)
		}
	}
	out := strings.Join(strings.Fields(b.String()), " ")
	if len(out) <= n {
		return out
	}
	cut := n - len("...")
	for cut > 0 && !utf8.RuneStart(out[cut]) {
		cut--
	}
	return out[:cut] + "..."
}

// foldText prepares text for phrase matching: lower case, format
// characters removed (zero-width spaces split words for a filter but not
// for a reader), typographic apostrophes made plain, white space collapsed,
// look-alike letters inside Latin words made Latin (see deconfuse).
func foldText(s string) string {
	s = deconfuse(s)
	var b strings.Builder
	b.Grow(len(s))
	space := true
	for _, r := range strings.ToLower(s) {
		switch {
		case unicode.Is(unicode.Cf, r):
			continue
		case unicode.IsSpace(r):
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		case r == '’':
			r = '\''
		}
		b.WriteRune(r)
		space = false
	}
	return strings.TrimSpace(b.String())
}
