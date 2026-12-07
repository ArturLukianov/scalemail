package extract

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"github.com/emersion/go-message/mail"
	"github.com/emersion/go-message/textproto"

	"scalemail/internal/core"
)

// MIME is the extract-mime plugin: body text, attachments with hashes and
// detected types, addresses from the sender headers and the envelope, and
// IP addresses of the client and the Received chain.
type MIME struct {
	lim Limits
}

func NewMIME(lim Limits) *MIME { return &MIME{lim: lim.withDefaults()} }

func (p *MIME) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        "extract-mime",
		Version:     "1.0.0",
		Description: "Body text, attachments, hashes, sender addresses and relay IPs from the MIME structure",
		Rules:       rules(RuleMalformedMIME, RuleMalformedHeader, RuleTooDeep, RuleLimitReached),
	}
}

func (p *MIME) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	var probs problems
	em := newEmitter(p.lim.MaxArtifactsPerType)
	var nText, nAttach, textBytes int

	top, err := walk(ctx, m.Raw, p.lim, &probs, func(pt *part) error {
		if pt.isBodyText() {
			if a, ok := p.bodyText(pt, &probs); ok {
				if em.add(a) {
					nText++
					textBytes += len(a.Value)
				}
			}
			return nil
		}
		att, hash, extra := p.attachment(pt, &probs)
		if em.add(att) {
			nAttach++
			if hash.Value != "" {
				em.add(hash)
			}
			for _, a := range extra {
				em.add(a)
			}
		}
		return nil
	})
	if err != nil {
		return core.Delta{}, err
	}

	p.addresses(top, m.Envelope.MailFrom, em, &probs)
	p.ips(top, m.Envelope.ClientIP, em)

	em.report(&probs)
	return core.Delta{
		Artifacts: em.out,
		Findings:  probs.findings(),
		Metrics: map[string]float64{
			"text_parts":  float64(nText),
			"attachments": float64(nAttach),
			"text_bytes":  float64(textBytes),
		},
	}, nil
}

func (p *MIME) bodyText(pt *part, probs *problems) (core.Artifact, bool) {
	attrs := map[string]string{"part": pt.Path}
	if cs := pt.Params["charset"]; cs != "" {
		attrs["charset"] = sanitize(strings.ToLower(cs), 40)
	}
	if pt.Embedded {
		attrs["embedded"] = "true"
	}
	var (
		text      string
		truncated bool
		loc       string
	)
	if pt.MediaType == "text/html" {
		loc = "body.html"
		src, cut := readText(pt, p.lim.MaxHTMLBytes, probs)
		if cut {
			probs.add(RuleLimitReached, "part %s: HTML cut at max_html_bytes=%d", pt.Path, p.lim.MaxHTMLBytes)
		}
		res := analyzeHTML(src, p.lim.MaxTextBytes)
		text, truncated = res.Text, cut || res.Truncated
		if res.Flat {
			attrs["html_flat"] = "true"
			probs.add(RuleLimitReached, "part %s: HTML nested too deep for the tree builder, read without structure; hidden text not detected", pt.Path)
		}
		if res.Hidden != "" {
			attrs["hidden_text"] = res.Hidden
		}
		if res.Forms > 0 {
			attrs["forms"] = strconv.Itoa(res.Forms)
		}
		if res.PasswordFields > 0 {
			attrs["password_fields"] = strconv.Itoa(res.PasswordFields)
		}
		analyzeActive(src).attrs(attrs)
		if strings.TrimSpace(text) == "" && len(attrs) == 1 {
			return core.Artifact{}, false
		}
	} else {
		loc = "body.plain"
		text, truncated = readText(pt, p.lim.MaxTextBytes, probs)
		if strings.TrimSpace(text) == "" {
			return core.Artifact{}, false
		}
	}
	if truncated {
		attrs["truncated"] = "true"
		probs.add(RuleLimitReached, "part %s: text cut at max_text_bytes=%d", pt.Path, p.lim.MaxTextBytes)
	}
	return core.Artifact{Type: core.ArtifactText, Value: text, Location: loc, Attrs: attrs}, true
}

// attachment hashes the decoded content as it streams by, so that a large
// file is never held in memory, and keeps the first bytes for detection.
// HTML, SVG, ZIP, PDF and calendar files are also kept up to max_scan_bytes
// for static inspection, which can add attributes and further artifacts
// (archive members, the readable text of the file).
func (p *MIME) attachment(pt *part, probs *problems) (att, hash core.Artifact, extra []core.Artifact) {
	name := pt.name()
	h := sha256.New()
	head := make([]byte, 0, detectHead)
	kind := scanKindOf(pt, nil)
	var keep []byte
	var size int64
	buf := make([]byte, 32<<10)
	for {
		n, err := pt.Body.Read(buf)
		if n > 0 {
			if len(head) < detectHead {
				head = append(head, buf[:min(n, detectHead-len(head))]...)
			}
			if kind == kindNone && size == 0 {
				kind = scanKindOf(pt, head)
			}
			if kind != kindNone && len(keep) < p.lim.MaxScanBytes {
				keep = append(keep, buf[:min(n, p.lim.MaxScanBytes-len(keep))]...)
			}
			if size < p.lim.MaxAttachmentBytes {
				h.Write(buf[:min(int64(n), p.lim.MaxAttachmentBytes-size)])
			}
			size += int64(n)
		}
		if err != nil {
			break
		}
	}

	detected, detectedType := detectType(head)
	attrs := map[string]string{
		"content_type":  pt.MediaType,
		"size":          strconv.FormatInt(size, 10),
		"detected_type": detectedType,
		"part":          pt.Path,
	}
	if ext := detected.Extension(); ext != "" {
		attrs["detected_ext"] = ext
	}
	if typeMismatch(detected, detectedType, pt.MediaType, pt.Filename) {
		attrs["type_mismatch"] = "true"
	}
	if pt.Disposition != "" {
		attrs["disposition"] = sanitize(pt.Disposition, 40)
	}
	if pt.Filename == "" {
		attrs["unnamed"] = "true"
	}
	if pt.Embedded {
		attrs["embedded"] = "true"
	}
	if kind != kindNone {
		if int64(len(keep)) < size {
			attrs["scan_truncated"] = "true"
			probs.add(RuleLimitReached, "part %s: only the first max_scan_bytes=%d bytes inspected", pt.Path, p.lim.MaxScanBytes)
		}
		extra = p.inspect(kind, pt, name, keep, detectedType, attrs)
	}
	if size > p.lim.MaxAttachmentBytes {
		attrs["hash_skipped"] = "too_large"
		probs.add(RuleLimitReached, "part %s: %d bytes, larger than max_attachment_bytes=%d, not hashed",
			pt.Path, size, p.lim.MaxAttachmentBytes)
		return core.Artifact{Type: core.ArtifactAttachment, Value: name, Location: "attachment", Attrs: attrs}, core.Artifact{}, extra
	}
	sum := hex.EncodeToString(h.Sum(nil))
	attrs["sha256"] = sum
	att = core.Artifact{Type: core.ArtifactAttachment, Value: name, Location: "attachment", Attrs: attrs}
	hash = core.Artifact{Type: core.ArtifactHash, Value: "sha256:" + sum, Location: "attachment:" + name}
	return att, hash, extra
}

var looseAddr = regexp.MustCompile(`[^\s<>()",;:@\[\]]{1,64}@[^\s<>()",;:@\[\]]{1,253}`)

// addresses emits email and domain artifacts for the sender headers and the
// envelope sender.
func (p *MIME) addresses(h textproto.Header, mailFrom string, em *emitter, probs *problems) {
	for _, key := range []string{"From", "Reply-To", "Sender"} {
		loc := "header." + key
		fields := h.FieldsByKey(key)
		for i := 0; fields.Next() && i < 20; i++ {
			raw := fields.Value()
			list, err := mail.ParseAddressList(raw)
			if err == nil {
				for _, a := range list {
					emitAddress(em, a.Address, a.Name, loc)
				}
				continue
			}
			probs.add(RuleMalformedHeader, "%s: %v", key, err)
			for _, addr := range looseAddr.FindAllString(decodeHeaderText(raw), 20) {
				emitAddress(em, addr, "", loc)
			}
		}
	}
	fields := h.FieldsByKey("Return-Path")
	for i := 0; fields.Next() && i < 5; i++ {
		emitAddress(em, bareAddress(fields.Value()), "", "header.Return-Path")
	}
	emitAddress(em, bareAddress(mailFrom), "", "envelope.from")
}

func bareAddress(s string) string {
	s = strings.TrimSpace(s)
	s = strings.TrimPrefix(s, "<")
	if i := strings.IndexByte(s, '>'); i >= 0 {
		s = s[:i]
	}
	return strings.TrimSpace(s)
}

func emitAddress(em *emitter, addr, name, loc string) {
	addr = sanitize(addr, 320)
	at := strings.LastIndexByte(addr, '@')
	if at <= 0 || at == len(addr)-1 {
		return
	}
	attrs := map[string]string{}
	if name = sanitize(name, 256); name != "" {
		attrs["display_name"] = name
	}
	em.add(core.Artifact{Type: core.ArtifactEmail, Value: addr, Location: loc, Attrs: attrs})
	domain := addr[at+1:]
	if strings.HasPrefix(domain, "[") {
		if ip, err := netip.ParseAddr(strings.TrimPrefix(strings.Trim(domain, "[]"), "IPv6:")); err == nil {
			em.add(ipArtifact(ip, loc, nil))
		}
		return
	}
	em.add(core.Artifact{Type: core.ArtifactDomain, Value: domain, Location: loc})
}

var (
	bracketIP = regexp.MustCompile(`\[(?:IPv6:)?([0-9A-Fa-f:.]{2,45})\]`)
	bareIPv4  = regexp.MustCompile(`(?:^|[^0-9.])(\d{1,3}(?:\.\d{1,3}){3})(?:$|[^0-9.])`)
	bareIPv6  = regexp.MustCompile(`(?:^|[\s(])(?:IPv6:)?([0-9A-Fa-f]{0,4}:[0-9A-Fa-f:.]{2,45})(?:$|[\s)\]])`)
)

const maxReceived = 50

// ips emits the SMTP client address and the addresses in the "from" clause
// of each Received header. The "by" clause names the receiving relay, often
// our own, and is left out.
func (p *MIME) ips(h textproto.Header, client string, em *emitter) {
	client = strings.TrimPrefix(strings.Trim(strings.TrimSpace(client), "[]"), "IPv6:")
	if ip, err := netip.ParseAddr(client); err == nil {
		em.add(ipArtifact(ip, "envelope.client", nil))
	}
	fields := h.FieldsByKey("Received")
	for hop := 0; fields.Next() && hop < maxReceived; hop++ {
		v := fields.Value()
		if i := indexFold(v, " by "); i >= 0 {
			v = v[:i]
		}
		seen := map[netip.Addr]bool{}
		for _, re := range []*regexp.Regexp{bracketIP, bareIPv4, bareIPv6} {
			for _, mm := range re.FindAllStringSubmatch(v, 10) {
				ip, err := netip.ParseAddr(mm[1])
				if err != nil || seen[ip] {
					continue
				}
				seen[ip] = true
				em.add(ipArtifact(ip, "header.Received", map[string]string{"hop": strconv.Itoa(hop)}))
			}
		}
	}
}

func ipArtifact(ip netip.Addr, loc string, attrs map[string]string) core.Artifact {
	if attrs == nil {
		attrs = map[string]string{}
	}
	ip = ip.Unmap()
	attrs["scope"] = ipScope(ip)
	return core.Artifact{Type: core.ArtifactIP, Value: ip.String(), Location: loc, Attrs: attrs}
}

func ipScope(ip netip.Addr) string {
	switch {
	case ip.IsLoopback():
		return "loopback"
	case ip.IsPrivate():
		return "private"
	case ip.IsLinkLocalUnicast():
		return "link-local"
	case ip.IsUnspecified(), ip.IsMulticast(), ip.IsLinkLocalMulticast(), ip.IsInterfaceLocalMulticast():
		return "special"
	}
	return "public"
}

// indexFold finds an ASCII substring ignoring case. Unlike strings.ToLower
// it keeps byte offsets intact for non-ASCII input.
func indexFold(s, sub string) int {
	for i := 0; i+len(sub) <= len(s); i++ {
		if strings.EqualFold(s[i:i+len(sub)], sub) {
			return i
		}
	}
	return -1
}
