package heuristics

import (
	"strings"

	"scalemail/internal/core"
	"scalemail/internal/plugins/normalize"
)

// builtinShorteners are services whose only purpose is to redirect. Link
// trackers of mail service providers are not shorteners: they belong to the
// sender's provider and show up in nearly every newsletter.
var builtinShorteners = []string{
	"bit.ly", "bitly.com", "j.mp", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "v.gd",
	"buff.ly", "rebrand.ly", "cutt.ly", "shorturl.at", "rb.gy", "t.ly", "tiny.cc", "s.id",
	"bl.ink", "shorte.st", "adf.ly", "tr.im", "x.co", "soo.gd", "clck.ru", "u.to", "qrco.de",
	"lnkd.in", "tiny.one", "shorturl.gg", "urlz.fr", "snip.ly", "short.io", "2u.pw", "surl.li",
}

// defaultSuspiciousTLDs are top-level domains with a high share of abuse in
// public phishing statistics, plus the file-extension TLDs .zip and .mov
// that make a link look like an attachment.
var defaultSuspiciousTLDs = []string{
	"zip", "mov", "top", "xyz", "click", "link", "gq", "tk", "ml", "cf", "ga", "work", "rest",
	"cam", "icu", "quest", "sbs", "cfd", "bond", "buzz", "monster", "cyou", "support", "country",
}

// urls calls fn for every url artifact with a host.
func (v *view) urls(fn func(a core.Artifact, host string)) {
	for _, a := range v.of(core.ArtifactURL) {
		if h := urlHost(a); h != "" {
			fn(a, h)
		}
	}
}

func (p *Plugin) urlIPHost(v *view) hit {
	var h hit
	v.urls(func(a core.Artifact, host string) {
		if isIP(host) {
			h.add(a.Value, a.ID)
		}
	})
	// The extractor turns numeric hosts (http://3232235777/, 0xC0A80001)
	// into ip artifacts that point back at their URL; the normalizer does
	// not read those notations as addresses.
	for _, a := range v.of(core.ArtifactIP) {
		if u := a.Attrs["url"]; u != "" {
			item := u
			if w := a.Attrs["written"]; w != "" {
				item = u + " (" + w + " is " + a.Value + ")"
			}
			h.add(item, a.ID)
		}
	}
	return h
}

// userinfo returns what stands before an @ in the authority of an
// absolute URL.
func userinfo(raw string) (string, bool) {
	i := strings.Index(raw, "://")
	if i <= 0 {
		return "", false
	}
	auth := raw[i+3:]
	if j := strings.IndexAny(auth, "/?#\\"); j >= 0 {
		auth = auth[:j]
	}
	j := strings.LastIndexByte(auth, '@')
	if j < 0 {
		return "", false
	}
	return auth[:j], true
}

func (p *Plugin) urlUserinfo(v *view) hit {
	var h hit
	v.urls(func(a core.Artifact, host string) {
		if _, ok := userinfo(urlTarget(a)); ok {
			h.add(a.Value+" goes to "+host, a.ID)
		}
	})
	return h
}

func (p *Plugin) urlPunycode(v *view) hit {
	var h hit
	v.urls(func(a core.Artifact, host string) {
		if isIP(host) || p.isProtected(host) || p.trustedHost(host) {
			return
		}
		_, ascii, ok := normalize.Domain(host)
		if ok && (strings.HasPrefix(ascii, "xn--") || strings.Contains(ascii, ".xn--")) {
			h.add(ascii+" ("+host+")", a.ID)
		}
	})
	return h
}

// underAny says whether host is one of names or under one of them.
func underAny(host string, names map[string]bool) (string, bool) {
	for h := host; h != ""; {
		if names[h] {
			return h, true
		}
		_, rest, ok := strings.Cut(h, ".")
		if !ok {
			break
		}
		h = rest
	}
	return "", false
}

func (p *Plugin) urlShortener(v *view) hit {
	var h hit
	v.urls(func(a core.Artifact, host string) {
		if s, ok := underAny(host, p.shorteners); ok && !p.trustedHost(host) {
			h.add(a.Value+" ("+s+")", a.ID)
		}
	})
	return h
}

func (p *Plugin) urlSuspiciousTLD(v *view) hit {
	var h hit
	v.urls(func(a core.Artifact, host string) {
		if isIP(host) || p.isProtected(host) || p.trustedHost(host) {
			return
		}
		if tld := host[strings.LastIndexByte(host, '.')+1:]; p.tlds[tld] {
			h.add(host+" (."+tld+")", a.ID)
		}
	})
	return h
}

// hostInText returns the host a link text shows, when the whole text is a
// URL or a host name ("https://corp.test/login", "www.corp.test",
// "corp.test/login"). Text like "invoice.pdf" or "v1.2" is no host: without
// a scheme or "www." the last label must be a real top-level domain.
func hostInText(text string) string {
	t := strings.Trim(strings.TrimSpace(text), "<>()[]{}\"'.,;:!?")
	if t == "" || strings.ContainsAny(t, " \t\r\n") || len(t) > 2048 {
		return ""
	}
	lower := strings.ToLower(t)
	raw, explicit := t, true
	switch {
	case strings.Contains(lower, "://"):
	case strings.HasPrefix(lower, "www."):
		raw = "http://" + t
	case strings.Contains(lower, "@") || strings.Contains(lower, ":"):
		return "" // an address, mailto: or tel:, not a link target
	default:
		raw, explicit = "http://"+t, false
	}
	_, _, host, ok := normalize.URL(raw)
	if !ok {
		return ""
	}
	if isIP(host) {
		return host
	}
	if !strings.Contains(host, ".") {
		return ""
	}
	if !explicit && !knownSuffix(host) {
		return ""
	}
	return host
}

func (p *Plugin) linkTextMismatch(v *view) hit {
	var h hit
	v.urls(func(a core.Artifact, host string) {
		shown := hostInText(a.Attrs["text"])
		if shown == "" {
			return
		}
		// Only the target matters for trust: text that shows a trusted
		// domain over a link elsewhere is exactly the deception.
		if orgDomain(shown) != orgDomain(host) && !p.trustedHost(host) {
			h.add("text shows "+shown+", link goes to "+host, a.ID)
		}
	})
	return h
}
