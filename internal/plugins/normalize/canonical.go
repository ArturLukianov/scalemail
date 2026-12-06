package normalize

import (
	"net/netip"
	"strings"
	"unicode"

	"golang.org/x/net/idna"
	"golang.org/x/text/unicode/norm"
)

// maxName bounds the work on one name; real ones have at most 253 bytes.
const maxName = 1024

// lookup is IDNA2008 lookup with UTS 46 mapping, but without the STD3
// host name rules: underscores occur in real names (_dmarc, _domainkey) and
// must not make a name lose its Unicode form.
var lookup = idna.New(idna.MapForLookup(), idna.StrictDomainName(false))

// Domain returns the canonical Unicode form of a host name (lower case, no
// trailing dot, punycode decoded) and its ASCII (punycode) form. IP
// literals come back unchanged apart from brackets. ok is false for an
// empty name.
//
// Names that IDNA refuses (underscores, bad punycode, mixed scripts that
// break the bidi rule) still get a best-effort form: a phishing domain is
// exactly the kind of name that may not be valid.
func Domain(h string) (unicodeForm, asciiForm string, ok bool) {
	h = strings.Trim(strings.ToLower(h), " \t\r\n.")
	if h == "" || len(h) > maxName {
		return "", "", false
	}
	if ip, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		s := ip.String()
		return s, s, true
	}
	asciiForm, err := lookup.ToASCII(h)
	if err != nil {
		if asciiForm, err = idna.Punycode.ToASCII(h); err != nil {
			asciiForm = h
		}
	}
	asciiForm = strings.ToLower(asciiForm)
	unicodeForm, err = lookup.ToUnicode(asciiForm)
	if err != nil {
		// Invalid punycode is shown as written, as browsers do: decoding
		// it anyway gives text that is no domain name.
		unicodeForm = asciiForm
	}
	unicodeForm = strings.ToLower(unicodeForm)
	if !plausible(unicodeForm) || len(unicodeForm) > maxName || asciiForm == "" {
		// Mapping produced something that is no host name ("xn--" alone
		// decodes to an empty label, some symbols map to spaces). Keep
		// the name as written so that the result is at least stable.
		unicodeForm = h
		if asciiForm, err = idna.Punycode.ToASCII(h); err != nil || asciiForm == "" {
			asciiForm = h
		}
	}
	return unicodeForm, asciiForm, true
}

// plausible accepts letters, digits, marks, '-' and '_' in non-empty
// labels.
func plausible(h string) bool {
	if h == "" {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" {
			return false
		}
		for _, r := range l {
			if !(unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) || r == '-' || r == '_') {
				return false
			}
		}
	}
	return true
}

var defaultPorts = map[string]string{"http": "80", "https": "443", "ftp": "21", "ftps": "990", "ws": "80", "wss": "443"}

// URL returns the canonical form of an absolute URL with a host: scheme and
// host in lower case, the host in Unicode, default port and fragment
// removed, an empty path written as "/"; path and query stay as written.
// asciiForm is the same URL with the
// punycode host; host is the canonical host. ok is false for URLs without
// a host (data:, javascript:, relative references).
func URL(raw string) (canonical, asciiForm, host string, ok bool) {
	raw = strings.TrimSpace(raw)
	scheme, userinfo, hostport, rest, ok := splitURL(raw)
	if !ok {
		return "", "", "", false
	}
	h, port := splitHostPort(hostport)
	uh, ah, ok := Domain(h)
	if !ok {
		return "", "", "", false
	}
	if port == defaultPorts[scheme] {
		port = ""
	}
	if i := strings.IndexByte(rest, '#'); i >= 0 {
		rest = rest[:i]
	}
	if rest == "" || rest[0] == '?' {
		rest = "/" + rest
	}
	build := func(host string) string {
		var b strings.Builder
		b.WriteString(scheme)
		b.WriteString("://")
		if userinfo != "" {
			b.WriteString(userinfo)
			b.WriteByte('@')
		}
		if strings.Contains(host, ":") {
			host = "[" + host + "]" // IPv6
		}
		b.WriteString(host)
		if port != "" {
			b.WriteByte(':')
			b.WriteString(port)
		}
		b.WriteString(rest)
		return b.String()
	}
	return build(uh), build(ah), uh, true
}

// splitURL cuts an absolute URL by hand. net/url refuses many URLs that
// browsers follow (bad escapes, spaces), and those are typical of phishing.
func splitURL(raw string) (scheme, userinfo, hostport, rest string, ok bool) {
	i := strings.Index(raw, "://")
	if i <= 0 {
		return "", "", "", "", false
	}
	scheme = strings.ToLower(raw[:i])
	for _, r := range scheme {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '+' || r == '-' || r == '.') {
			return "", "", "", "", false
		}
	}
	authority := raw[i+3:]
	if j := strings.IndexAny(authority, "/?#\\"); j >= 0 {
		authority, rest = authority[:j], authority[j:]
	}
	if j := strings.LastIndexByte(authority, '@'); j >= 0 {
		userinfo, authority = authority[:j], authority[j+1:]
	}
	if authority == "" {
		return "", "", "", "", false
	}
	return scheme, userinfo, authority, rest, true
}

func splitHostPort(hp string) (host, port string) {
	if strings.HasPrefix(hp, "[") {
		if j := strings.IndexByte(hp, ']'); j >= 0 {
			host = hp[1:j]
			if strings.HasPrefix(hp[j+1:], ":") {
				port = hp[j+2:]
			}
			return host, port
		}
	}
	if j := strings.LastIndexByte(hp, ':'); j >= 0 && strings.Count(hp, ":") == 1 {
		return hp[:j], hp[j+1:]
	}
	return hp, ""
}

// Email returns the canonical address (lower case, Unicode domain), the
// address with the punycode domain, and the canonical domain.
func Email(addr string) (canonical, asciiForm, domain string, ok bool) {
	addr = strings.TrimSpace(addr)
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return "", "", "", false
	}
	local := strings.ToLower(addr[:at])
	ud, ad, ok := Domain(addr[at+1:])
	if !ok {
		return "", "", "", false
	}
	return local + "@" + ud, local + "@" + ad, ud, true
}

// confusables maps characters that look like a Latin letter to that
// letter. It covers digits and the Cyrillic, Greek, Armenian and Latin
// look-alikes used in homograph domains; it is not the full Unicode
// confusables table, which would fold far more than look-alike detection
// needs and hide real differences.
var confusables = map[rune]string{
	'0': "o", '1': "l", '3': "e", '4': "a", '5': "s", '6': "b", '7': "t", '8': "b", '9': "g", '|': "l",
	// Cyrillic
	'а': "a", 'в': "b", 'г': "r", 'е': "e", 'к': "k", 'м': "m", 'н': "h", 'о': "o", 'п': "n", 'р': "p",
	'с': "c", 'т': "t", 'у': "y", 'х': "x", 'ш': "w", 'щ': "w", 'ь': "b", 'і': "i", 'ј': "j", 'ѕ': "s",
	'ԁ': "d", 'ԛ': "q", 'ԝ': "w", 'ӏ': "l", 'һ': "h", 'ѡ': "w", 'ү': "y", 'ɡ': "g",
	// Greek
	'α': "a", 'β': "b", 'γ': "y", 'ε': "e", 'η': "n", 'ι': "i", 'κ': "k", 'μ': "u", 'ν': "v", 'ο': "o",
	'π': "n", 'ρ': "p", 'σ': "o", 'ς': "c", 'τ': "t", 'υ': "u", 'χ': "x", 'ω': "w",
	// Armenian
	'օ': "o", 'ս': "u", 'ց': "g", 'ո': "n", 'հ': "h",
	// Latin letters without a decomposition
	'ı': "i", 'ȷ': "j", 'ł': "l", 'ø': "o", 'đ': "d", 'ħ': "h", 'ƅ': "b", 'ɑ': "a", 'ɩ': "i",
}

var multiFold = strings.NewReplacer("rn", "m", "vv", "w")

// Skeleton folds a name so that look-alikes compare equal: compatibility
// decomposition (full-width and mathematical letters become plain ones),
// accents dropped, the confusables above mapped, and "rn" read as "m".
// "paypa1.com", "раураl.com" and "pаypal.com" all give "paypal.com". Use it
// only to compare two skeletons, never as a name.
func Skeleton(s string) string {
	s = norm.NFKD.String(strings.ToLower(s))
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if unicode.Is(unicode.Mn, r) {
			continue
		}
		if m, ok := confusables[r]; ok {
			b.WriteString(m)
			continue
		}
		b.WriteRune(r)
	}
	return multiFold.Replace(b.String())
}
