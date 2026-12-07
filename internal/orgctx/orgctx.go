// Package orgctx validates the company context (core.OrgContext) and keeps
// the value in force: the configuration file's, or one edited in the
// console and stored in the database.
//
// The context is operator text, but it is shown in the console and sent to
// a language model, which may be an external service, so it is bounded and
// cleaned like anything else that leaves the gateway: counts and lengths are
// limited, control and formatting characters are dropped, domains and
// addresses must be valid. What does not validate is refused with an error
// that names the field, never silently cut.
package orgctx

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"scalemail/internal/core"
)

// Limits are the bounds Normalize enforces. The API publishes them so that
// the console can check a value before sending it.
type Limits struct {
	MaxBytes        int `json:"max_bytes"`        // the whole value, JSON-encoded
	NameRunes       int `json:"name_runes"`       // organisation name
	Domains         int `json:"domains"`          // own domains
	DomainBytes     int `json:"domain_bytes"`     // one domain name, ASCII form
	People          int `json:"people"`           //
	Partners        int `json:"partners"`         //
	Services        int `json:"services"`         //
	EntryNameRunes  int `json:"entry_name_runes"` // name of a person, partner or service
	RoleRunes       int `json:"role_runes"`       //
	AddressBytes    int `json:"address_bytes"`    //
	EntryDomains    int `json:"entry_domains"`    // domains of one partner or service
	NoteRunes       int `json:"note_runes"`       // note of a service
	Procedures      int `json:"procedures"`       //
	TopicRunes      int `json:"topic_runes"`      //
	ProcedureRunes  int `json:"procedure_runes"`  // text of one procedure
	NotesRunes      int `json:"notes_runes"`      // free notes
	TrustedDomains  int `json:"trusted_domains"`  //
	ReportsProblems int `json:"-"`                // at most this many problems in one error
}

// DefaultLimits keep the whole context near 16 KiB: enough for a real
// organisation profile, small enough to send with every model request.
var DefaultLimits = Limits{
	MaxBytes:        16 << 10,
	NameRunes:       200,
	Domains:         50,
	DomainBytes:     253,
	People:          50,
	Partners:        50,
	Services:        30,
	EntryNameRunes:  100,
	RoleRunes:       100,
	AddressBytes:    254,
	EntryDomains:    10,
	NoteRunes:       300,
	Procedures:      20,
	TopicRunes:      100,
	ProcedureRunes:  2000,
	NotesRunes:      2000,
	TrustedDomains:  50,
	ReportsProblems: 20,
}

// Problem is one thing wrong with a submitted context.
type Problem struct {
	Field   string `json:"field"` // e.g. "people[2].address"
	Message string `json:"message"`
}

// ValidationError lists what is wrong with a submitted context.
type ValidationError struct {
	Problems []Problem
}

func (e *ValidationError) Error() string {
	parts := make([]string, len(e.Problems))
	for i, p := range e.Problems {
		parts[i] = p.Field + ": " + p.Message
	}
	return "company context: " + strings.Join(parts, "; ")
}

type checker struct {
	lim      Limits
	problems []Problem
}

func (c *checker) fail(field, format string, a ...any) {
	if len(c.problems) < c.lim.ReportsProblems {
		c.problems = append(c.problems, Problem{Field: field, Message: fmt.Sprintf(format, a...)})
	}
}

// Normalize returns the cleaned context with its Revision set, or a
// *ValidationError. Entries left completely empty (a blank row in the
// console) are dropped; lists are never nil in the result.
func Normalize(in core.OrgContext) (core.OrgContext, error) {
	return NormalizeWith(in, DefaultLimits)
}

func NormalizeWith(in core.OrgContext, lim Limits) (core.OrgContext, error) {
	c := &checker{lim: lim}
	out := core.OrgContext{
		Domains: []string{}, People: []core.OrgPerson{}, Partners: []core.OrgPartner{},
		Services: []core.OrgService{}, Procedures: []core.OrgProcedure{}, TrustedDomains: []string{},
	}
	out.Name = c.line("name", in.Name, lim.NameRunes)
	out.Domains = c.domains("domains", in.Domains, lim.Domains)

	for i, p := range in.People {
		f := fmt.Sprintf("people[%d]", i)
		q := core.OrgPerson{
			Name:    c.line(f+".name", p.Name, lim.EntryNameRunes),
			Address: c.address(f+".address", p.Address),
			Role:    c.line(f+".role", p.Role, lim.RoleRunes),
		}
		if q == (core.OrgPerson{}) && strings.TrimSpace(p.Address) == "" {
			continue
		}
		if q.Name == "" {
			c.fail(f+".name", "a person needs a name")
		}
		out.People = append(out.People, q)
	}
	if len(out.People) > lim.People {
		c.fail("people", "at most %d people", lim.People)
	}

	for i, p := range in.Partners {
		f := fmt.Sprintf("partners[%d]", i)
		q := core.OrgPartner{Name: c.line(f+".name", p.Name, lim.EntryNameRunes), Domains: c.domains(f+".domains", p.Domains, lim.EntryDomains)}
		if q.Name == "" && len(q.Domains) == 0 && blank(p.Domains) {
			continue
		}
		if q.Name == "" {
			c.fail(f+".name", "a partner needs a name")
		}
		if len(q.Domains) == 0 && blank(p.Domains) {
			c.fail(f+".domains", "a partner needs at least one domain")
		}
		out.Partners = append(out.Partners, q)
	}
	if len(out.Partners) > lim.Partners {
		c.fail("partners", "at most %d partners", lim.Partners)
	}

	for i, s := range in.Services {
		f := fmt.Sprintf("services[%d]", i)
		q := core.OrgService{
			Name:    c.line(f+".name", s.Name, lim.EntryNameRunes),
			Domains: c.domains(f+".domains", s.Domains, lim.EntryDomains),
			Note:    c.line(f+".note", s.Note, lim.NoteRunes),
		}
		if q.Name == "" && len(q.Domains) == 0 && q.Note == "" && blank(s.Domains) {
			continue
		}
		if q.Name == "" {
			c.fail(f+".name", "a service needs a name")
		}
		if len(q.Domains) == 0 && blank(s.Domains) {
			c.fail(f+".domains", "a service needs at least one domain")
		}
		out.Services = append(out.Services, q)
	}
	if len(out.Services) > lim.Services {
		c.fail("services", "at most %d services", lim.Services)
	}

	for i, p := range in.Procedures {
		f := fmt.Sprintf("procedures[%d]", i)
		q := core.OrgProcedure{Topic: c.line(f+".topic", p.Topic, lim.TopicRunes), Text: c.text(f+".text", p.Text, lim.ProcedureRunes)}
		if q == (core.OrgProcedure{}) {
			continue
		}
		if q.Topic == "" {
			c.fail(f+".topic", "a procedure needs a topic")
		}
		if q.Text == "" {
			c.fail(f+".text", "a procedure needs a text")
		}
		out.Procedures = append(out.Procedures, q)
	}
	if len(out.Procedures) > lim.Procedures {
		c.fail("procedures", "at most %d procedures", lim.Procedures)
	}
	out.Notes = c.text("notes", in.Notes, lim.NotesRunes)
	out.TrustedDomains = c.domains("trusted_domains", in.TrustedDomains, lim.TrustedDomains)
	for i, d := range out.TrustedDomains {
		// A public suffix (co.uk) would trust every organisation under it.
		if isPublicSuffix(d) {
			c.fail(fmt.Sprintf("trusted_domains[%d]", i), "%q is a public suffix, not the domain of one organisation", d)
		}
	}

	if len(c.problems) == 0 {
		data, _ := json.Marshal(out)
		if len(data) > lim.MaxBytes {
			c.fail("context", "%d bytes in all, at most %d", len(data), lim.MaxBytes)
		}
	}
	if len(c.problems) > 0 {
		return core.OrgContext{}, &ValidationError{Problems: c.problems}
	}
	out.Revision = Revision(&out)
	return out, nil
}

func blank(list []string) bool {
	for _, s := range list {
		if strings.TrimSpace(s) != "" {
			return false
		}
	}
	return true
}

// Revision is a short hash of the content.
func Revision(o *core.OrgContext) string {
	cp := *o
	cp.Revision = ""
	data, _ := json.Marshal(cp)
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:8])
}

// cleanText drops invalid UTF-8, control characters other than line breaks
// and tabs, and formatting characters (bidirectional overrides, zero-width
// characters), which can make text read differently from what it is.
func cleanText(s string) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.ReplaceAll(s, "\r\n", "\n")
	return strings.Map(func(r rune) rune {
		switch {
		case r == '\n' || r == '\t':
			return r
		case r == '\r':
			return '\n'
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, s)
}

// line is a single-line field: whitespace runs become one space.
func (c *checker) line(field, s string, maxRunes int) string {
	s = strings.Join(strings.Fields(cleanText(s)), " ")
	if n := utf8.RuneCountInString(s); n > maxRunes {
		c.fail(field, "%d characters, at most %d", n, maxRunes)
	}
	return s
}

// text is a multi-line field: line breaks stay, trailing spaces and more
// than one blank line in a row go.
func (c *checker) text(field, s string, maxRunes int) string {
	lines := strings.Split(cleanText(s), "\n")
	out := make([]string, 0, len(lines))
	for _, l := range lines {
		l = strings.TrimRightFunc(l, unicode.IsSpace)
		if l == "" && len(out) > 0 && out[len(out)-1] == "" {
			continue
		}
		out = append(out, l)
	}
	s = strings.TrimSpace(strings.Join(out, "\n"))
	if n := utf8.RuneCountInString(s); n > maxRunes {
		c.fail(field, "%d characters, at most %d", n, maxRunes)
	}
	return s
}

func (c *checker) domains(field string, in []string, max int) []string {
	out := []string{}
	for i, d := range in {
		if strings.TrimSpace(d) == "" {
			continue
		}
		u, err := Domain(d, c.lim.DomainBytes)
		if err != nil {
			c.fail(fmt.Sprintf("%s[%d]", field, i), "%q %v", clip(d, 80), err)
			continue
		}
		if !contains(out, u) {
			out = append(out, u)
		}
	}
	if len(out) > max {
		c.fail(field, "at most %d domains", max)
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func clip(s string, n int) string {
	s = cleanText(s)
	if utf8.RuneCountInString(s) <= n {
		return s
	}
	return string([]rune(s)[:n]) + "..."
}

// strict is IDNA2008 for registration-like checks: host name rules, bidi
// rule and DNS lengths. Operator input should be a real name, unlike names
// in messages, which normalize.Domain takes as they come.
var strict = idna.New(idna.MapForLookup(), idna.BidiRule(), idna.VerifyDNSLength(true), idna.StrictDomainName(true))

// Domain validates a domain name and returns it in lower-case Unicode form.
func Domain(s string, maxBytes int) (string, error) {
	s = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s)), ".")
	if s == "" {
		return "", fmt.Errorf("is empty")
	}
	if _, err := netip.ParseAddr(strings.Trim(s, "[]")); err == nil {
		return "", fmt.Errorf("is an IP address, not a domain name")
	}
	if strings.ContainsAny(s, "/:@ ") {
		return "", fmt.Errorf("is not a domain name (give only the name, without scheme, path or address)")
	}
	a, err := strict.ToASCII(s)
	if err != nil {
		return "", fmt.Errorf("is not a valid domain name")
	}
	if len(a) > maxBytes {
		return "", fmt.Errorf("is longer than %d bytes", maxBytes)
	}
	labels := strings.Split(a, ".")
	if len(labels) < 2 {
		return "", fmt.Errorf("needs at least two labels (example.com)")
	}
	if tld := labels[len(labels)-1]; strings.Trim(tld, "0123456789") == "" {
		return "", fmt.Errorf("has a numeric top-level label")
	}
	u, err := strict.ToUnicode(a)
	if err != nil {
		return "", fmt.Errorf("is not a valid domain name")
	}
	return strings.ToLower(u), nil
}

var localPart = regexp.MustCompile("^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")

func (c *checker) address(field, s string) string {
	s = strings.TrimSpace(cleanText(s))
	if s == "" {
		return ""
	}
	if len(s) > c.lim.AddressBytes {
		c.fail(field, "longer than %d bytes", c.lim.AddressBytes)
		return s
	}
	at := strings.LastIndexByte(s, '@')
	if at < 1 || len(s[:at]) > 64 || !localPart.MatchString(s[:at]) {
		c.fail(field, "%q is not an e-mail address (local@domain, without a display name)", clip(s, 80))
		return s
	}
	d, err := Domain(s[at+1:], c.lim.DomainBytes)
	if err != nil {
		c.fail(field, "domain of %q %v", clip(s, 80), err)
		return s
	}
	return s[:at] + "@" + d
}

// isPublicSuffix says whether d (validated, Unicode) is a public suffix
// such as co.uk, under which unrelated organisations register names.
func isPublicSuffix(d string) bool {
	a, err := strict.ToASCII(d)
	if err != nil {
		return false
	}
	ps, _ := publicsuffix.PublicSuffix(a)
	return ps == a
}

// Covers reports whether host (any case, Unicode or punycode) is one of
// domains or a subdomain of one, and returns that domain. domains are
// normalized context domains (lower-case Unicode).
func Covers(host string, domains []string) (string, bool) {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" || len(domains) == 0 {
		return "", false
	}
	if u, err := idna.Lookup.ToUnicode(h); err == nil {
		h = strings.ToLower(u)
	}
	for _, d := range domains {
		if h == d || strings.HasSuffix(h, "."+d) {
			return d, true
		}
	}
	return "", false
}

// Line cleans a single-line value as the context fields are cleaned:
// control and formatting characters dropped, whitespace runs folded.
func Line(s string) string { return strings.Join(strings.Fields(cleanText(s)), " ") }

// Address validates an e-mail address (local@domain, no display name, a
// dot-atom local part) and returns it with the domain in lower-case Unicode
// form.
func Address(s string) (string, error) {
	c := &checker{lim: DefaultLimits}
	c.lim.ReportsProblems = 1
	out := c.address("address", s)
	if out == "" {
		return "", errors.New("is empty")
	}
	if len(c.problems) > 0 {
		return "", errors.New(c.problems[0].Message)
	}
	return out, nil
}

// IsPublicSuffix says whether d, a domain validated by Domain, is a public
// suffix (co.uk, com) rather than the name of one organisation.
func IsPublicSuffix(d string) bool { return isPublicSuffix(d) }

// TrustedDomain reports whether host is under a trusted domain of o. Being
// under one is a fact about a link or an aligned sender; it never lowers a
// score (see docs/architecture.md, "Trusted domains").
func TrustedDomain(o *core.OrgContext, host string) (string, bool) {
	if o == nil {
		return "", false
	}
	return Covers(host, o.TrustedDomains)
}
