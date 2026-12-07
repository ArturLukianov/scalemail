package extract

import (
	"bytes"
	"context"
	"net/netip"
	"net/url"
	"path"
	"strings"

	"scalemail/internal/core"
)

// URLs is the extract-urls plugin: URLs from plain text, from HTML
// attributes and from text-like attachments, a domain (or ip) artifact per
// distinct host, and e-mail addresses written in the body.
type URLs struct {
	lim Limits
}

func NewURLs(lim Limits) *URLs { return &URLs{lim: lim.withDefaults()} }

func (p *URLs) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        "extract-urls",
		Version:     "1.0.0",
		Description: "URLs, link texts, hosts and e-mail addresses from the bodies, including defanged forms",
		// MIME problems are reported by extract-mime; this plugin only
		// reports its own limits.
		Rules: rules(RuleLimitReached),
	}
}

// urlCollector turns what the parsers found into artifacts.
type urlCollector struct {
	em    *emitter
	hosts map[string]bool
}

func (p *URLs) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	var probs, mimeProbs problems
	c := &urlCollector{em: newEmitter(p.lim.MaxArtifactsPerType), hosts: map[string]bool{}}

	_, err := walk(ctx, m.Raw, p.lim, &mimeProbs, func(pt *part) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		switch {
		case pt.isBodyText() && pt.MediaType == "text/plain":
			text, _ := readText(pt, p.lim.MaxTextBytes, &mimeProbs)
			c.text(text, "body.plain", p.lim.MaxArtifactsPerType)
		case pt.isBodyText():
			src, _ := readText(pt, p.lim.MaxHTMLBytes, &mimeProbs)
			c.html(src, "body.html", p.lim)
		case icsLike(pt):
			src, _ := readText(pt, p.lim.MaxHTMLBytes, &mimeProbs)
			c.text(icsText(src, p.lim.MaxHTMLBytes), "attachment:"+pt.name(), p.lim.MaxArtifactsPerType)
		case scanKindOf(pt, nil) == kindPDF:
			data, _ := readAtMost(pt.Body, p.lim.MaxScanBytes)
			if !bytes.HasPrefix(data, []byte("%PDF-")) {
				break
			}
			loc := "attachment:" + pt.name()
			info := scanPDF(data, 0, 0)
			for _, u := range info.URIs {
				raw, attrs, ok := classifyLink(u, nil)
				if !ok {
					if addr, isMail := mailtoAddress(u); isMail {
						c.email(addr)
					}
					continue
				}
				attrs["source"] = "pdf-link"
				c.url(raw, loc, attrs)
			}
			c.text(info.Text, loc, p.lim.MaxArtifactsPerType)
		case textLike(pt):
			loc := "attachment:" + pt.name()
			src, _ := readText(pt, p.lim.MaxHTMLBytes, &mimeProbs)
			if htmlLike(pt, src) {
				c.html(src, loc, p.lim)
			} else {
				c.text(src, loc, p.lim.MaxArtifactsPerType)
			}
		}
		return nil
	})
	if err != nil {
		return core.Delta{}, err
	}
	c.em.report(&probs)
	return core.Delta{
		Artifacts: c.em.out,
		Findings:  probs.findings(),
		Metrics:   map[string]float64{"urls": float64(c.em.counts[core.ArtifactURL])},
	}, nil
}

// textLike selects attachments worth scanning for URLs: HTML attachments
// are a common way to ship a phishing form past link scanners.
func textLike(pt *part) bool {
	if strings.HasPrefix(pt.MediaType, "text/") || pt.MediaType == "image/svg+xml" ||
		pt.MediaType == "application/xhtml+xml" {
		return true
	}
	switch strings.ToLower(path.Ext(pt.Filename)) {
	case ".htm", ".html", ".shtml", ".xhtml", ".svg", ".txt", ".url":
		return true
	}
	return false
}

func htmlLike(pt *part, src string) bool {
	switch pt.MediaType {
	case "text/html", "application/xhtml+xml", "image/svg+xml":
		return true
	}
	switch strings.ToLower(path.Ext(pt.Filename)) {
	case ".htm", ".html", ".shtml", ".xhtml", ".svg":
		return true
	}
	head := strings.ToLower(clip(strings.TrimSpace(src), 512))
	return strings.HasPrefix(head, "<!doctype html") || strings.HasPrefix(head, "<html")
}

func (c *urlCollector) text(s, loc string, maxItems int) {
	res := scanText(s, maxItems*3)
	for _, u := range res.URLs {
		attrs := map[string]string{}
		if u.Effective != "" {
			attrs["effective"] = u.Effective
		}
		if u.Obfuscated {
			attrs["obfuscated"] = "true"
		}
		if u.Scheme != "" {
			attrs["scheme"] = u.Scheme
		}
		c.url(u.Value, loc, attrs)
	}
	for _, e := range res.Emails {
		c.email(e)
	}
	for _, d := range res.Domains {
		c.host(d, loc, map[string]string{"obfuscated": "true"})
	}
}

func (c *urlCollector) html(src, loc string, lim Limits) {
	res := analyzeHTML(src, lim.MaxTextBytes)
	base, _ := url.Parse(res.Base)
	if base != nil && !base.IsAbs() {
		base = nil
	}
	linked := map[string]bool{}
	for _, l := range res.Links {
		raw, attrs, ok := classifyLink(l.URL, base)
		if !ok {
			if addr, isMail := mailtoAddress(l.URL); isMail {
				c.email(addr)
			}
			continue
		}
		attrs["tag"] = l.Tag
		if l.Text != "" && (l.Tag == "a" || l.Tag == "area") {
			attrs["text"] = l.Text
		}
		if l.Hidden {
			attrs["hidden"] = "true"
		}
		linked[raw] = true
		c.url(raw, loc, attrs)
	}
	// URLs written in the visible text but not linked, and defanged ones.
	scan := scanText(res.Text, lim.MaxArtifactsPerType*3)
	for _, u := range scan.URLs {
		if linked[u.Value] {
			continue
		}
		attrs := map[string]string{}
		if u.Effective != "" {
			attrs["effective"] = u.Effective
		}
		if u.Obfuscated {
			attrs["obfuscated"] = "true"
		}
		if u.Scheme != "" {
			attrs["scheme"] = u.Scheme
		}
		c.url(u.Value, loc, attrs)
	}
	for _, e := range scan.Emails {
		c.email(e)
	}
	for _, d := range scan.Domains {
		c.host(d, loc, map[string]string{"obfuscated": "true"})
	}
}

// classifyLink decides whether an HTML attribute value is a URL worth an
// artifact. Relative links are resolved against <base> when there is one;
// without it they point back at the message and carry no host.
func classifyLink(raw string, base *url.URL) (string, map[string]string, bool) {
	attrs := map[string]string{}
	raw = strings.TrimSpace(raw)
	lower := strings.ToLower(raw)
	if sc := otherScheme(lower); sc != "" {
		attrs["scheme"] = sc
	}
	switch {
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"),
		strings.HasPrefix(lower, "ftp://"), strings.HasPrefix(lower, "ftps://"),
		strings.HasPrefix(lower, "file:"):
	case strings.HasPrefix(lower, `\\`):
		// A UNC path (\\host\share, \\host@SSL\DavWWWRoot\...): Windows
		// opens it over SMB or WebDAV and offers the user's credentials.
		attrs["scheme"] = "unc"
		if eff := uncURL(raw); eff != "" {
			attrs["effective"] = eff
		}
	case strings.HasPrefix(lower, "data:image/"):
		// Inline pictures; extract-qr looks into them.
		return "", nil, false
	case strings.HasPrefix(lower, "data:"), strings.HasPrefix(lower, "javascript:"),
		strings.HasPrefix(lower, "vbscript:"):
		// Kept because they run or render content without a host; the value
		// is cut because data: URLs can carry whole documents.
	case strings.HasPrefix(lower, "//"):
		attrs["effective"] = "http:" + raw
	case strings.HasPrefix(lower, "mailto:"), strings.HasPrefix(lower, "tel:"), strings.HasPrefix(lower, "sms:"),
		strings.HasPrefix(lower, "cid:"), strings.HasPrefix(lower, "#"), strings.HasPrefix(lower, "about:"):
		return "", nil, false
	default:
		if ref := refang(raw); ref != raw && schemeRe.MatchString(ref) {
			attrs["effective"] = ref
			attrs["obfuscated"] = "true"
			break
		}
		if attrs["scheme"] != "" {
			// Another scheme (search-ms:, ms-msdt:, ms-word:, ...): kept,
			// since protocol handlers start local programs.
			if eff := handlerTarget(raw); eff != "" {
				attrs["effective"] = eff
			}
			break
		}
		if base == nil || strings.Contains(strings.SplitN(lower, "/", 2)[0], ":") {
			return "", nil, false
		}
		ref, err := url.Parse(raw)
		if err != nil {
			return "", nil, false
		}
		attrs["effective"] = base.ResolveReference(ref).String()
	}
	return raw, attrs, true
}

func mailtoAddress(raw string) (string, bool) {
	raw = strings.TrimSpace(raw)
	if len(raw) < 7 || !strings.EqualFold(raw[:7], "mailto:") {
		return "", false
	}
	addr := raw[7:]
	if i := strings.IndexByte(addr, '?'); i >= 0 {
		addr = addr[:i]
	}
	if dec, err := url.PathUnescape(addr); err == nil {
		addr = dec
	}
	if i := strings.IndexByte(addr, ','); i >= 0 {
		addr = addr[:i]
	}
	addr = strings.TrimSpace(addr)
	return addr, isEmail(addr)
}

func (c *urlCollector) url(raw, loc string, attrs map[string]string) {
	raw = sanitize(raw, maxURLLen+1)
	if len(raw) > maxURLLen {
		raw = clip(raw, maxURLLen)
		attrs["truncated"] = "true"
	}
	if raw == "" {
		return
	}
	for k, v := range attrs {
		attrs[k] = sanitize(v, maxURLLen)
	}
	if !c.em.add(core.Artifact{Type: core.ArtifactURL, Value: raw, Location: loc, Attrs: attrs}) {
		return
	}
	eff := raw
	if e := attrs["effective"]; e != "" {
		eff = e
	}
	if h := urlHost(eff); h != "" {
		c.host(h, loc, map[string]string{"url": clip(raw, 512)})
	}
}

// host emits one artifact per distinct host: an ip artifact for address
// literals (including the single-number IPv4 form), a domain otherwise.
func (c *urlCollector) host(h, loc string, attrs map[string]string) {
	h = sanitize(h, 253)
	key := strings.TrimSuffix(strings.ToLower(h), ".")
	if key == "" || c.hosts[key] {
		return
	}
	if ip, err := netip.ParseAddr(strings.Trim(h, "[]")); err == nil {
		c.hosts[key] = true
		c.em.add(ipArtifact(ip, loc, attrs))
		return
	}
	if ip, ok := numericIPv4(h); ok {
		c.hosts[key] = true
		attrs["written"] = h
		c.em.add(ipArtifact(ip, loc, attrs))
		return
	}
	if !isHostName(h) && key != "localhost" {
		return
	}
	c.hosts[key] = true
	c.em.add(core.Artifact{Type: core.ArtifactDomain, Value: h, Location: loc, Attrs: attrs})
}

func (c *urlCollector) email(addr string) {
	addr = sanitize(addr, 320)
	if !c.em.add(core.Artifact{Type: core.ArtifactEmail, Value: addr, Location: "body"}) {
		return
	}
	if at := strings.LastIndexByte(addr, '@'); at > 0 {
		c.host(addr[at+1:], "body", map[string]string{"email": addr})
	}
}
