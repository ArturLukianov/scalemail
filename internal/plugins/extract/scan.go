package extract

import (
	"net/netip"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"
)

// textURL is a URL found in free text.
type textURL struct {
	Value      string // as written
	Effective  string // what the URL means once refanged and given a scheme; "" when equal to Value
	Obfuscated bool   // written defanged, e.g. hxxp:// or example[.]com
	Scheme     string // set for UNC paths ("unc") and protocol handlers (search-ms, ms-msdt, ...)
}

type scanResult struct {
	URLs    []textURL
	Emails  []string
	Domains []string // bare host names that were written defanged
}

const (
	maxURLLen   = 4096
	maxTokenLen = 8192
)

// scanText finds URLs, e-mail addresses and defanged host names in plain
// text. It works on white-space separated tokens because URLs contain no
// white space, and that keeps defanged forms such as "evil[.]com" in one
// piece where a URL regular expression would stop at the bracket.
func scanText(s string, maxItems int) scanResult {
	var res scanResult
	full := func() bool { return len(res.URLs)+len(res.Emails)+len(res.Domains) >= maxItems }
	for _, tok := range strings.FieldsFunc(s, isTokenSep) {
		if full() {
			break
		}
		if len(tok) > maxTokenLen {
			continue
		}
		tok = trimToken(tok)
		if len(tok) < 4 {
			continue
		}
		ref := refang(tok)
		obf := ref != tok
		if u, ok := findURL(tok, ref, obf); ok {
			res.URLs = append(res.URLs, u)
			continue
		}
		lower := strings.ToLower(ref)
		if strings.HasPrefix(lower, "mailto:") {
			ref = ref[len("mailto:"):]
			if i := strings.IndexByte(ref, '?'); i >= 0 {
				ref = ref[:i]
			}
		}
		if isEmail(ref) {
			res.Emails = append(res.Emails, ref)
			continue
		}
		if obf && isHostName(ref) {
			res.Domains = append(res.Domains, ref)
		}
	}
	return res
}

func isTokenSep(r rune) bool {
	return unicode.IsSpace(r) || r == '<' || r == '>' || r == '"' || r == '`' || r == '|' ||
		r == ' ' || r == '​'
}

var schemeRe = regexp.MustCompile(`(?i)(?:https?|ftps?|file)://`)

// findURL finds a URL in one token. tok is the token as written, ref the
// same token refanged.
func findURL(tok, ref string, obf bool) (textURL, bool) {
	if strings.HasPrefix(tok, "\\\\") {
		if eff := uncURL(tok); eff != "" && isUNCHost(urlHost(eff)) {
			return textURL{Value: tok, Effective: eff, Scheme: "unc"}, true
		}
		return textURL{}, false
	}
	if sc := textHandler(strings.ToLower(tok)); sc != "" {
		return textURL{Value: tok, Effective: handlerTarget(tok), Scheme: sc}, true
	}
	if loc := schemeRe.FindStringIndex(ref); loc != nil {
		eff := ref[loc[0]:]
		if !hasHost(eff) {
			return textURL{}, false
		}
		val := eff
		if obf {
			// Positions differ after refanging; the whole token is the
			// closest thing to "as written".
			val = tok
		}
		u := textURL{Value: val, Obfuscated: obf}
		if eff != val {
			u.Effective = eff
		}
		return u, true
	}
	if len(ref) > 4 && strings.EqualFold(ref[:4], "www.") && isHostName(hostPart(ref)) {
		return textURL{Value: tok, Effective: "http://" + ref, Obfuscated: obf}, true
	}
	return textURL{}, false
}

func hostPart(s string) string {
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.LastIndexByte(s, ':'); i >= 0 {
		if _, err := strconv.Atoi(s[i+1:]); err == nil {
			s = s[:i]
		}
	}
	return s
}

// hasHost says whether an absolute URL has a plausible host.
func hasHost(raw string) bool {
	h := urlHost(raw)
	if h == "" {
		return false
	}
	if _, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		return true
	}
	return h == "localhost" || isHostName(h) || isNumericHost(h)
}

// urlHost returns the host of an absolute URL, also when net/url refuses
// it: phishing URLs are often not valid.
func urlHost(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		return u.Hostname()
	}
	i := strings.Index(raw, "://")
	if i < 0 {
		return ""
	}
	rest := raw[i+3:]
	if j := strings.IndexAny(rest, "/?#\\"); j >= 0 {
		rest = rest[:j]
	}
	if j := strings.LastIndexByte(rest, '@'); j >= 0 {
		rest = rest[j+1:]
	}
	if strings.HasPrefix(rest, "[") {
		if j := strings.IndexByte(rest, ']'); j >= 0 {
			return rest[1:j]
		}
	}
	if j := strings.LastIndexByte(rest, ':'); j >= 0 {
		rest = rest[:j]
	}
	return rest
}

var (
	refangScheme = regexp.MustCompile(`(?i)\b(?:hxxp|hxp|h\*\*p|h\[tt\]p|htxp)(s?)\b`)
	refangFTP    = regexp.MustCompile(`(?i)\bfxp(s?)\b`)
	refangColon  = regexp.MustCompile(`\[:\]|\(:\)|\{:\}|\[://\]|\(://\)`)
	refangDot    = regexp.MustCompile(`(?i)\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)|\{dot\}`)
	refangAt     = regexp.MustCompile(`(?i)\[@\]|\(@\)|\{@\}|\[at\]|\(at\)|\{at\}`)
)

// refang undoes the usual ways of writing an indicator so that it is not
// clickable. Phishing mail uses the same tricks to get past filters.
func refang(s string) string {
	if !strings.ContainsAny(s, "[({*xX") {
		return s
	}
	s = refangScheme.ReplaceAllString(s, "http$1")
	s = refangFTP.ReplaceAllString(s, "ftp$1")
	s = refangColon.ReplaceAllStringFunc(s, func(m string) string {
		if strings.Contains(m, "//") {
			return "://"
		}
		return ":"
	})
	s = refangDot.ReplaceAllString(s, ".")
	s = refangAt.ReplaceAllString(s, "@")
	return s
}

// trimToken removes punctuation that surrounds a URL in prose. Closing
// brackets are kept when they are balanced inside the token, as in
// Wikipedia-style URLs.
func trimToken(t string) string {
	t = strings.TrimLeft(t, `'([{*,;:!?`)
	for len(t) > 0 {
		r, size := utf8.DecodeLastRuneInString(t)
		switch r {
		case '.', ',', ';', ':', '!', '?', '\'', '*', '”', '’', '»':
			t = t[:len(t)-size]
			continue
		case ')':
			if strings.Count(t, "(") < strings.Count(t, ")") {
				t = t[:len(t)-1]
				continue
			}
		case ']':
			if strings.Count(t, "[") < strings.Count(t, "]") {
				t = t[:len(t)-1]
				continue
			}
		case '}':
			if strings.Count(t, "{") < strings.Count(t, "}") {
				t = t[:len(t)-1]
				continue
			}
		}
		break
	}
	return t
}

var emailRe = regexp.MustCompile(`^[\p{L}\p{N}!#$%&'*+/=?^_{|}~.\-]{1,64}@([\p{L}\p{N}\-]+(?:\.[\p{L}\p{N}\-]+)+)$`)

func isEmail(s string) bool {
	if len(s) > 254 {
		return false
	}
	m := emailRe.FindStringSubmatch(s)
	return m != nil && isHostName(m[1])
}

// isHostName accepts names of at least two labels with a top-level label
// that is letters (or punycode), so that "file.pdf" style tokens are rare
// and version numbers are never taken for hosts.
func isHostName(h string) bool {
	h = strings.TrimSuffix(h, ".")
	if len(h) < 3 || len(h) > 253 {
		return false
	}
	labels := strings.Split(h, ".")
	if len(labels) < 2 {
		return false
	}
	for _, l := range labels {
		if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
			return false
		}
		for _, r := range l {
			if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || unicode.Is(unicode.Mn, r)) {
				return false
			}
		}
	}
	tld := strings.ToLower(labels[len(labels)-1])
	if strings.HasPrefix(tld, "xn--") {
		return len(tld) > 4
	}
	if utf8.RuneCountInString(tld) < 2 {
		return false
	}
	for _, r := range tld {
		if !unicode.IsLetter(r) {
			return false
		}
	}
	return true
}

// isNumericHost recognises hosts that browsers read as an IPv4 address
// written as one number, decimal or hexadecimal (http://3232235777/).
func isNumericHost(h string) bool {
	_, ok := numericIPv4(h)
	return ok
}

func numericIPv4(h string) (netip.Addr, bool) {
	var (
		n   uint64
		err error
	)
	switch {
	case len(h) > 2 && (strings.HasPrefix(h, "0x") || strings.HasPrefix(h, "0X")):
		n, err = strconv.ParseUint(h[2:], 16, 32)
	case h != "" && strings.Trim(h, "0123456789") == "":
		n, err = strconv.ParseUint(h, 10, 32)
	default:
		return netip.Addr{}, false
	}
	if err != nil {
		return netip.Addr{}, false
	}
	return netip.AddrFrom4([4]byte{byte(n >> 24), byte(n >> 16), byte(n >> 8), byte(n)}), true
}

// isUNCHost accepts server names in UNC paths: host names, single-label
// names (an intranet server) and IP addresses.
func isUNCHost(h string) bool {
	if h == "" {
		return false
	}
	if _, err := netip.ParseAddr(h); err == nil {
		return true
	}
	for _, r := range h {
		if !(unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '.' || r == '_') {
			return false
		}
	}
	return true
}
