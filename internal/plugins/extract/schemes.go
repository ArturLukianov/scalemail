package extract

import (
	"net/url"
	"regexp"
	"strings"
)

var schemePrefix = regexp.MustCompile(`^([a-z][a-z0-9+.\-]{1,31}):`)

// otherScheme returns the scheme of a lower-case link when it is not http
// or https ("" otherwise). Single letters are drive names (c:\...), not
// schemes.
func otherScheme(lower string) string {
	m := schemePrefix.FindStringSubmatch(lower)
	if m == nil || m[1] == "http" || m[1] == "https" {
		return ""
	}
	return m[1]
}

// uncURL turns a UNC path into a file: URL with the server as host:
// \\host@SSL@8443\DavWWWRoot\x becomes file://host/DavWWWRoot/x. The
// @SSL and @port suffixes select WebDAV over HTTPS and are not part of the
// host. "" when there is no plausible server name.
func uncURL(raw string) string {
	rest := strings.TrimPrefix(strings.ReplaceAll(raw, "/", `\`), `\\`)
	if rest == raw {
		return ""
	}
	host, p, _ := strings.Cut(rest, `\`)
	for {
		i := strings.LastIndexByte(host, '@')
		if i < 0 {
			break
		}
		host = host[:i]
	}
	host = strings.TrimSuffix(host, ".")
	if host == "" || len(host) > 253 || strings.ContainsAny(host, " \t?#%:<>\"") {
		return ""
	}
	return "file://" + host + "/" + strings.ReplaceAll(p, `\`, "/")
}

// handlerTarget finds the server a protocol-handler link reaches: the
// location: of a search-ms: query (a remote folder shown as if it were
// local), or the URL an Office handler opens (ms-word:ofe|u|https://...).
func handlerTarget(raw string) string {
	dec := raw
	if d, err := url.PathUnescape(raw); err == nil {
		dec = d
	}
	// indexFold keeps byte offsets of dec; strings.ToLower would not for
	// some non-ASCII input.
	isSearch := hasPrefixFold(dec, "search-ms:") || hasPrefixFold(dec, "search:")
	if i := indexFold(dec, "location:"); i >= 0 && isSearch {
		loc := dec[i+len("location:"):]
		if j := strings.IndexByte(loc, '&'); j >= 0 {
			loc = loc[:j]
		}
		if strings.HasPrefix(loc, `\\`) {
			return uncURL(loc)
		}
		if hasPrefixFold(loc, "http://") || hasPrefixFold(loc, "https://") {
			return loc
		}
		return ""
	}
	if i := indexFold(dec, "|u|"); i >= 0 {
		u := dec[i+3:]
		if j := strings.IndexByte(u, '|'); j >= 0 {
			u = u[:j]
		}
		if hasPrefixFold(u, "http://") || hasPrefixFold(u, "https://") {
			return u
		}
	}
	return ""
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

// textHandler recognises protocol-handler links written in plain text,
// which some clients make clickable: search-ms:, ms-*: handlers.
func textHandler(lower string) string {
	sc := otherScheme(lower)
	switch {
	case sc == "search-ms", strings.HasPrefix(sc, "ms-") && len(lower) > len(sc)+2:
		return sc
	case sc == "search" && (strings.Contains(lower, "query=") || strings.Contains(lower, "crumb=")):
		return sc
	}
	return ""
}
