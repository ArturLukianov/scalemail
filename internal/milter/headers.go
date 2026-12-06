package milter

import "strings"

// authservID returns the authserv-id of an Authentication-Results value
// (RFC 8601): the first token before ';', without comments or a version,
// lower-cased for comparison.
func authservID(v string) string {
	v, _, _ = strings.Cut(v, ";")
	// Drop comments; they do not nest in practice in this position.
	var b strings.Builder
	depth := 0
	for _, r := range v {
		switch {
		case r == '(':
			depth++
		case r == ')' && depth > 0:
			depth--
		case depth == 0:
			b.WriteRune(r)
		}
	}
	f := strings.Fields(b.String())
	if len(f) == 0 {
		return ""
	}
	return strings.ToLower(f[0])
}

const foldWidth = 78

// fold breaks a long header value we add into lines of about 78 characters,
// as RFC 5322 recommends. Values that already contain line breaks are left
// as they are. Folding only ever puts a line break before existing white
// space, which relaxed DKIM canonicalization ignores. DKIM-Signature is
// special: it is folded only inside the b= tag, whose white space DKIM
// ignores under every canonicalization, so a signature made before folding
// stays valid.
func fold(name, value string) string {
	if strings.ContainsAny(value, "\r\n") || len(name)+2+len(value) <= foldWidth {
		return value
	}
	if strings.EqualFold(name, "DKIM-Signature") {
		return foldDKIMSignature(value)
	}
	words := strings.Split(value, " ")
	var b strings.Builder
	line := len(name) + 2
	for i, w := range words {
		if i > 0 {
			if line+1+len(w) > foldWidth && line > 1 {
				b.WriteString("\n ")
				line = 1
			} else {
				b.WriteByte(' ')
				line++
			}
		}
		b.WriteString(w)
		line += len(w)
	}
	return b.String()
}

func foldDKIMSignature(value string) string {
	tags := strings.Split(value, ";")
	for i, tag := range tags {
		k, v, ok := strings.Cut(tag, "=")
		if !ok || strings.TrimSpace(k) != "b" {
			continue
		}
		v = strings.Join(strings.Fields(v), "")
		var b strings.Builder
		b.WriteString(k + "=")
		const chunk = 64
		for len(v) > chunk {
			b.WriteString(v[:chunk])
			b.WriteString("\n\t")
			v = v[chunk:]
		}
		b.WriteString(v)
		// Nothing outside the value moves: under simple canonicalization
		// white space before the tag name would be signed.
		tags[i] = b.String()
	}
	return strings.Join(tags, ";")
}
