package heuristics

import (
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"unicode"

	"scalemail/internal/core"
)

// Rules for current delivery techniques: active content in HTML and SVG
// attachments (HTML smuggling, redirect pages, ClickFix pages), paste-and-run
// instructions, protocol-handler and UNC links, callback phishing, archive
// tricks, device-code and consent lures, text obfuscation. They work from
// the attributes extract-mime and extract-urls set (see
// internal/plugins/extract/active.go, inspect.go, schemes.go) and live in
// their own table so that the original catalogue stays as it was.
//
// Scores follow the scheme of allRules. Two combinations reach quarantine
// on purpose, each from independent facts rather than one rule: an HTML or
// SVG attachment (HEUR-HTML-ATTACHMENT, 3) that contains script
// (HEUR-ATTACHMENT-SCRIPT, 7) is held, because a document mailed from
// outside that runs code when opened locally has no common legitimate use
// (HTML reports with script are the price, and can be released); and an
// executable inside an archive scores HEUR-ATTACHMENT-EXECUTABLE (6) plus
// HEUR-ARCHIVE-EXECUTABLE (4). No single rule reaches quarantine.
var modernRules = []rule{
	{id: "HEUR-ATTACHMENT-SCRIPT", title: "HTML or SVG attachment contains script",
		desc: "An HTML or SVG attachment has script elements, event handler attributes or javascript: links; opened from disk it runs code in the browser.",
		sev:  core.SeverityCritical, score: 7, check: (*Plugin).attachmentScript},
	{id: "HEUR-HTML-SMUGGLING", title: "Attachment assembles a file in the browser (HTML smuggling)",
		desc: "Script in an HTML or SVG attachment builds a file in the browser (Blob or createObjectURL together with decoding, embedded base64 or a scripted download), or the attachment offers a data: URL as a download.",
		sev:  core.SeverityCritical, score: 6, check: (*Plugin).htmlSmuggling},
	{id: "HEUR-ATTACHMENT-REDIRECT", title: "HTML attachment redirects the browser",
		desc: "An HTML or SVG attachment sends the browser elsewhere by a meta refresh or by script, the shape of a local page that forwards to a credential site.",
		sev:  core.SeverityError, check: (*Plugin).attachmentRedirect},
	{id: "HEUR-SCRIPT-OBFUSCATED", title: "Obfuscated script in an attachment",
		desc: "Script in an HTML or SVG attachment hides its function names (strings split and joined, escapes, bracket calls) or builds code at run time (eval, Function).",
		sev:  core.SeverityError, check: (*Plugin).scriptObfuscated},
	{id: "HEUR-SCRIPT-CLIPBOARD", title: "Script in an attachment writes to the clipboard",
		desc: "Script in an HTML or SVG attachment puts text on the clipboard, as fake CAPTCHA (ClickFix) pages do before telling the reader to paste it.",
		sev:  core.SeverityWarning, check: (*Plugin).scriptClipboard},
	{id: "HEUR-PASTE-AND-RUN", title: "Text tells the reader to paste and run a command",
		desc: "The text tells the reader to open the Run dialog (Win+R, Win+X) and paste, or to open a terminal and paste under a human-verification pretext (ClickFix).",
		sev:  core.SeverityCritical, score: 6, check: (*Plugin).pasteAndRun},
	{id: "HEUR-URL-DANGEROUS-SCHEME", title: "Link with a dangerous scheme or a UNC path",
		desc: "A link uses file:, a UNC or WebDAV path to an outside server, an Office protocol handler or a non-image data: URL; the strong form is a scheme that runs code or opens a remote folder as local (javascript:, vbscript:, search-ms:, ms-msdt:, ...).",
		sev:  core.SeverityError, strongSev: core.SeverityCritical, strongScore: 6, check: (*Plugin).dangerousScheme},
	{id: "HEUR-CALLBACK-PHONE", title: "Charge notice that asks the reader to call a number",
		desc: "The text reports a charge, renewal or order with an amount and asks the reader to call a phone number to cancel or dispute it, with no link to a web site: the callback phishing pattern.",
		sev:  core.SeverityCritical, wording: true, check: (*Plugin).callbackPhone},
	{id: "HEUR-ARCHIVE-PASSWORD", title: "Archive password given in the message",
		desc: "The message has an archive attachment and gives its password in the text, which keeps scanners out while the reader can still open it.",
		sev:  core.SeverityWarning, check: (*Plugin).archivePassword},
	{id: "HEUR-ATTACHMENT-RISKY-CONTAINER", title: "Container or shortcut attachment that can run code",
		desc: "An attachment (or archive member) is a OneNote notebook, RDP connection, library, search-connector or settings shortcut, ClickOnce reference, diagnostic package or similar file that carries or launches code.",
		sev:  core.SeverityCritical, check: (*Plugin).riskyContainer},
	{id: "HEUR-ARCHIVE-EXECUTABLE", title: "Executable inside an archive",
		desc: "An archive attachment contains a program, script, shortcut or disk image; the archive hides it from attachment filters and from the mail client's warning.",
		sev:  core.SeverityError, check: (*Plugin).archiveExecutable},
	{id: "HEUR-TEXT-OBFUSCATION", title: "Text written to hide words from filters",
		desc: "Visible text has invisible characters inside words, words that mix Latin with Cyrillic or Greek look-alike letters, or letters written as numeric HTML character references.",
		sev:  core.SeverityWarning, check: (*Plugin).textObfuscation},
	{id: "HEUR-URL-REDIRECT", title: "Link through a redirect to another site",
		desc: "A link carries another URL as a parameter and leads to an organisation other than both the link's host and the sender; the strong form uses a well-known open redirector (search engine, social network).",
		sev:  core.SeverityWarning, strongSev: core.SeverityCritical, strongScore: 5, check: (*Plugin).urlRedirect},
	{id: "HEUR-OAUTH-CONSENT", title: "Link asks for consent to mailbox or file access",
		desc: "A link goes straight to an identity provider's authorization page asking for mail, file or offline access for an application (consent phishing).",
		sev:  core.SeverityCritical, check: (*Plugin).oauthConsent},
	{id: "HEUR-DEVICE-CODE", title: "Text asks the reader to enter a code on a device login page",
		desc: "The text points to a device-code login page and gives a code to enter there. The genuine flow shows the code on the device that asks for it, never in an e-mail.",
		sev:  core.SeverityCritical, check: (*Plugin).deviceCode},
	{id: "HEUR-CALENDAR-LURE", title: "Calendar invitation with pressure wording and a link",
		desc: "A calendar invitation uses pressure wording and links outside the protected domains. Genuine invitations carry meeting links but rarely pressure.",
		sev:  core.SeverityWarning, wording: true, check: (*Plugin).calendarLure},
	{id: "HEUR-PDF-LINK-ONLY", title: "PDF that is little more than a link",
		desc: "A PDF attachment has almost no text (under 200 letters) but a link or a QR code leading outside the protected domains: a document made only to carry a link past URL rewriting and scanning. A genuine document has text to read.",
		sev:  core.SeverityCritical, check: (*Plugin).pdfLinkOnly},
}

func init() { allRules = append(allRules, modernRules...) }

func attrInt(a core.Artifact, k string) int {
	n, _ := strconv.Atoi(a.Attrs[k])
	return n
}

// attachments calls fn for every attachment artifact that is a file of the
// message (not an archive member).
func (v *view) attachments(fn func(a core.Artifact)) {
	for _, a := range v.of(core.ArtifactAttachment) {
		if a.Attrs["archive"] == "" {
			fn(a)
		}
	}
}

func (p *Plugin) attachmentScript(v *view) hit {
	var h hit
	v.attachments(func(a core.Artifact) {
		s, e, j := attrInt(a, "scripts"), attrInt(a, "event_handlers"), attrInt(a, "javascript_urls")
		if s+e+j == 0 {
			return
		}
		var parts []string
		for _, x := range []struct {
			n    int
			what string
		}{{s, "script element"}, {e, "event handler"}, {j, "javascript: link"}} {
			if x.n > 0 {
				parts = append(parts, strconv.Itoa(x.n)+" "+x.what+"(s)")
			}
		}
		h.add(a.Value+": "+strings.Join(parts, ", "), a.ID)
	})
	return h
}

func (p *Plugin) htmlSmuggling(v *view) hit {
	var h hit
	v.attachments(func(a core.Artifact) {
		blob := attrInt(a, "js_blob") + attrInt(a, "js_object_url")
		builds := blob > 0 && (attrInt(a, "js_decode") > 0 || attrInt(a, "base64_max") > 0 || attrInt(a, "js_download") > 0)
		data := attrInt(a, "data_downloads")
		if !builds && data == 0 {
			return
		}
		var parts []string
		for _, k := range []string{"js_blob", "js_object_url", "js_decode", "js_download", "base64_max", "data_downloads"} {
			if n := attrInt(a, k); n > 0 {
				parts = append(parts, strings.TrimPrefix(k, "js_")+"="+strconv.Itoa(n))
			}
		}
		h.add(a.Value+": "+strings.Join(parts, " "), a.ID)
	})
	return h
}

func (p *Plugin) attachmentRedirect(v *view) hit {
	var h hit
	v.attachments(func(a core.Artifact) {
		switch mr := a.Attrs["meta_refresh"]; {
		case mr != "" && mr != "(reload)":
			h.add(a.Value+": meta refresh to "+mr, a.ID)
		case attrInt(a, "js_redirect") > 0:
			h.add(a.Value+": script sets the location", a.ID)
		}
	})
	return h
}

func (p *Plugin) scriptObfuscated(v *view) hit {
	var h hit
	v.attachments(func(a core.Artifact) {
		obf, ev := attrInt(a, "js_obfuscation"), attrInt(a, "js_eval")
		if obf >= 5 || ev > 0 {
			h.add(a.Value+": "+strconv.Itoa(obf)+" obfuscation step(s), "+strconv.Itoa(ev)+" run-time code construct(s)", a.ID)
		}
	})
	return h
}

func (p *Plugin) scriptClipboard(v *view) hit {
	var h hit
	v.attachments(func(a core.Artifact) {
		if attrInt(a, "js_clipboard") > 0 {
			h.add(a.Value+": script writes to the clipboard", a.ID)
		}
	})
	return h
}

// textOf is the text the reader can be told something in: the subject,
// every text artifact (bodies and readable attachments) and the hidden
// text of HTML parts, which scripts on a ClickFix page reveal.
type textPiece struct {
	id, loc, text string
}

func (v *view) texts() []textPiece {
	out := []textPiece{{loc: "subject", text: foldText(v.subject())}}
	for _, a := range v.of(core.ArtifactText) {
		t := a.Value
		if len(t) > maxUrgencyText {
			t = t[:maxUrgencyText]
		}
		out = append(out, textPiece{a.ID, a.Location, foldText(t)})
		if hid := a.Attrs["hidden_text"]; hid != "" {
			out = append(out, textPiece{a.ID, a.Location + " (hidden)", foldText(hid)})
		}
	}
	return out
}

var (
	runDialog  = regexp.MustCompile(`\b(?:win|windows)(?:\s*logo)?(?:\s*key)?\s*(?:\+|and|&|plus)\s*(?:r|x)\b|\brun (?:dialog|box|prompt|window)\b|⊞\s*\+?\s*(?:r|x)\b`)
	terminal   = regexp.MustCompile(`\b(?:terminal|powershell|command prompt|cmd(?:\.exe)?)\b`)
	pasteKeys  = regexp.MustCompile(`\b(?:ctrl|control|cmd|command)\s*(?:\+|and)?\s*v\b|⌘\s*\+?\s*v\b|\bpaste\b`)
	humanCheck = regexp.MustCompile(`verify (?:that )?you(?: are|'re) (?:a )?human|not a robot|captcha|human verification|verification step|prove (?:that )?you(?: are|'re) human|fix (?:the |this )?(?:display )?(?:error|issue|problem)|fix it`)
)

func (p *Plugin) pasteAndRun(v *view) hit {
	var h hit
	// The steps can be split between the body and an attachment, or between
	// visible and hidden text; they count together.
	var all strings.Builder
	var ids []string
	for _, t := range v.texts() {
		all.WriteString(t.text)
		all.WriteString("\n")
		if t.id != "" {
			ids = append(ids, t.id)
		}
	}
	text := all.String()
	run, paste := runDialog.FindString(text), pasteKeys.FindString(text)
	if paste == "" {
		return h
	}
	switch {
	case run != "":
		h.add("\""+run+"\" and \""+paste+"\"", ids...)
	case terminal.MatchString(text):
		if hc := humanCheck.FindString(text); hc != "" {
			h.add("\""+terminal.FindString(text)+"\", \""+paste+"\" and \""+hc+"\"", ids...)
		}
	}
	return h
}

// strongSchemes run code, start programs or show a remote folder as if it
// were local; no ordinary e-mail link uses them.
var strongSchemes = map[string]bool{
	"javascript": true, "vbscript": true, "search-ms": true, "search": true, "ms-msdt": true,
	"ms-officecmd": true, "ms-appinstaller": true, "ms-cxh": true, "ms-cxh-full": true, "mk": true,
	"its": true, "ms-its": true, "hcp": true, "ms-search": true, "ms-settings": true, "jar": true,
}

// mediumSchemes reach files or Office documents directly. SharePoint and
// intranet mail do use some of them, so they score less.
var mediumSchemes = map[string]bool{
	"file": true, "unc": true, "ms-word": true, "ms-excel": true, "ms-powerpoint": true, "ms-visio": true,
	"ms-access": true, "ms-project": true, "ms-publisher": true, "ms-spd": true, "ms-infopath": true,
	"webdav": true, "davs": true, "smb": true,
}

func (p *Plugin) dangerousScheme(v *view) hit {
	var h hit
	for _, a := range v.of(core.ArtifactURL) {
		sc := a.Attrs["scheme"]
		switch {
		case strongSchemes[sc]:
			h.add(sc+": "+a.Value, a.ID)
			h.strong = true
		case sc == "data":
			lower := strings.ToLower(a.Value)
			if !strings.HasPrefix(lower, "data:image/") || strings.HasPrefix(lower, "data:image/svg") {
				h.add(clean(a.Value, 80), a.ID)
				h.strong = h.strong || strings.HasPrefix(lower, "data:text/html") || strings.HasPrefix(lower, "data:image/svg")
			}
		case mediumSchemes[sc]:
			host := urlHost(a)
			// \\fileserver\share and file://intranet/... are how an
			// organisation points at its own servers.
			if host == "" || host == "localhost" || p.isProtected(host) || !strings.Contains(host, ".") && !isIP(host) {
				continue
			}
			h.add(sc+" to "+host+": "+a.Value, a.ID)
		}
	}
	return h
}

var (
	phoneRe  = regexp.MustCompile(`(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]\d{3}[\s.-]\d{3,4}\b|\+\d[\d\s().-]{8,16}\d`)
	amountRe = regexp.MustCompile(`[$€£]\s?\d[\d,]*(?:\.\d{2})?|\b(?:usd|eur|gbp|chf)\s?\d[\d,]*(?:\.\d{2})?|\d[\d,]*(?:\.\d{2})?\s?(?:usd|eur|gbp|dollars|euros)\b`)
	chargeRe = regexp.MustCompile(`\b(?:renew(?:ed|al)?|subscription|charged?|order|purchase[d]?|invoice|billed|transaction|auto-?renew(?:al)?|debited)\b`)
	callRe   = regexp.MustCompile(`\b(?:call|contact|dial|reach|phone)\b`)
	cancelRe = regexp.MustCompile(`\b(?:cancel(?:lation)?|refund|dispute|not authori[sz]e|didn't authori[sz]e|unauthori[sz]ed|fraud department|stop the payment|not your order|not recogni[sz]e)\b`)
)

func (p *Plugin) callbackPhone(v *view) hit {
	var h hit
	// A real vendor links to its web site; the callback scam needs the
	// reader on the phone and leaves links out.
	for _, a := range v.of(core.ArtifactURL) {
		if strings.HasPrefix(a.Location, "body.") && a.Attrs["tag"] != "img" && a.Attrs["scheme"] == "" {
			return h
		}
	}
	for _, t := range v.texts() {
		phone := phoneRe.FindString(t.text)
		amount := amountRe.FindString(t.text)
		if phone == "" || amount == "" || !chargeRe.MatchString(t.text) || !callRe.MatchString(t.text) || !cancelRe.MatchString(t.text) {
			continue
		}
		h.add(t.loc+": "+amount+", call "+phone+" to "+cancelRe.FindString(t.text), t.id)
		return h
	}
	return h
}

var archiveExts = map[string]bool{"zip": true, "rar": true, "7z": true, "tar": true, "gz": true, "tgz": true, "bz2": true, "xz": true, "cab": true, "ace": true, "arj": true, "lzh": true, "z": true}

var passwordRe = regexp.MustCompile(`\b(?:password|passcode|passwort|kennwort|mot de passe|contraseña|пароль|pwd|pw)\b\s*(?:is|:|=|-|–)?\s*["'“]?([^\s"'”]{3,32})`)

func (p *Plugin) archivePassword(v *view) hit {
	var h hit
	var arch []string
	var ids []string
	v.attachments(func(a core.Artifact) {
		last, _ := extensions(a.Value)
		if archiveExts[last] || archiveTypes[a.Attrs["detected_type"]] || a.Attrs["detected_type"] == "application/x-7z-compressed" || a.Attrs["encrypted"] == "true" {
			arch = append(arch, a.Value)
			ids = append(ids, a.ID)
		}
	})
	if len(arch) == 0 {
		return h
	}
	for _, t := range v.texts() {
		if strings.HasPrefix(t.loc, "attachment:") {
			continue
		}
		if m := passwordRe.FindStringSubmatch(t.text); m != nil && !stopWord[m[1]] {
			h.add(arch[0]+", password given in "+t.loc, append(ids, t.id)...)
			return h
		}
	}
	return h
}

// stopWord are words that follow "password" in ordinary text ("password
// reset", "password for your account") and are not a password.
var stopWord = map[string]bool{
	"reset": true, "for": true, "and": true, "the": true, "will": true, "has": true, "expires": true,
	"expired": true, "change": true, "policy": true, "manager": true, "protected": true, "was": true,
	"you": true, "your": true, "with": true, "to": true, "of": true, "in": true, "must": true, "should": true,
	"requirements": true, "again": true, "here": true, "below": true, "separately": true, "follows": true,
}

// riskyContainerExts carry or launch code without being programs in the
// sense of executableExts.
var riskyContainerExts = map[string]bool{
	"one": true, "onepkg": true, "onetoc2": true, "rdp": true, "library-ms": true, "searchconnector-ms": true,
	"settingcontent-ms": true, "appref-ms": true, "diagcab": true, "xbap": true, "wsc": true, "sct": true,
	"iqy": true, "slk": true, "xlam": true, "ppam": true, "theme": true, "themepack": true, "mshxml": true,
	"udl": true, "website": true, "glk": true, "cpl": false,
}

func (p *Plugin) riskyContainer(v *view) hit {
	var h hit
	for _, a := range v.of(core.ArtifactAttachment) {
		if last, _ := extensions(a.Value); riskyContainerExts[last] {
			item := a.Value + " (." + last + ")"
			if arc := a.Attrs["archive"]; arc != "" {
				item += " in " + arc
			}
			h.add(item, a.ID)
		}
	}
	return h
}

func (p *Plugin) archiveExecutable(v *view) hit {
	var h hit
	for _, a := range v.of(core.ArtifactAttachment) {
		arc := a.Attrs["archive"]
		if arc == "" {
			continue
		}
		last, _ := extensions(a.Value)
		if executableExts[last] || executableTypes[a.Attrs["detected_type"]] || riskyContainerExts[last] {
			h.add(a.Value+" in "+arc, a.ID)
		}
	}
	return h
}

func (p *Plugin) textObfuscation(v *view) hit {
	var h hit
	check := func(id, loc, s string) {
		zw, mixed := hiddenInWords(s)
		if zw >= 3 {
			h.add(loc+": "+strconv.Itoa(zw)+" invisible character(s) inside words", id)
		}
		if len(mixed) >= 2 {
			h.add(loc+": words mixing Latin and look-alike letters: "+strings.Join(mixed[:min(len(mixed), 3)], ", "), id)
		}
	}
	check("", "subject", v.subject())
	for _, a := range v.of(core.ArtifactText) {
		t := a.Value
		if len(t) > maxUrgencyText {
			t = t[:maxUrgencyText]
		}
		check(a.ID, a.Location, t)
		if n := attrInt(a, "letter_refs"); n >= 20 {
			h.add(a.Location+": "+strconv.Itoa(n)+" letters written as numeric character references", a.ID)
		}
	}
	return h
}

// hiddenInWords counts format characters (zero-width space, joiner, soft
// hyphen, ...) between two Latin letters, and lists words whose letters are
// mostly Latin with at least one Cyrillic or Greek look-alike.
func hiddenInWords(s string) (zw int, mixed []string) {
	rs := []rune(s)
	for i := 1; i+1 < len(rs); i++ {
		if !unicode.Is(unicode.Cf, rs[i]) {
			continue
		}
		j := i + 1
		for j < len(rs) && unicode.Is(unicode.Cf, rs[j]) {
			j++
		}
		if j < len(rs) && isLatinLetter(rs[i-1]) && isLatinLetter(rs[j]) {
			zw++
		}
	}
	for _, w := range strings.FieldsFunc(s, func(r rune) bool { return !unicode.IsLetter(r) && !unicode.Is(unicode.Cf, r) }) {
		latin, look := 0, 0
		for _, r := range w {
			switch {
			case isLatinLetter(r):
				latin++
			case latinLookalike[r] != 0:
				look++
			}
		}
		if look > 0 && latin > 0 && len(mixed) < 50 {
			mixed = append(mixed, w)
		}
	}
	return zw, mixed
}

// knownRedirectors are open redirectors of large sites, abused because the
// link shows a trusted host.
var knownRedirectors = map[string]bool{
	"google.com": true, "bing.com": true, "facebook.com": true, "youtube.com": true, "linkedin.com": true,
	"twitter.com": true, "x.com": true, "duckduckgo.com": true, "yandex.ru": true, "baidu.com": true,
	"instagram.com": true, "doubleclick.net": true, "slack-redir.net": true, "t.me": true, "vk.com": true,
}

var redirectParams = []string{"url", "u", "q", "target", "redirect", "redirect_url", "redirect_uri", "dest", "destination", "next", "goto", "link", "continue", "return", "returnurl", "out", "to", "r"}

func (p *Plugin) urlRedirect(v *view) hit {
	var h hit
	sender := senderOrg(v)
	v.urls(func(a core.Artifact, host string) {
		if a.Attrs["scheme"] != "" || isOAuthAuthorize(urlTarget(a)) {
			return
		}
		target := embeddedURL(urlTarget(a))
		if target == "" {
			return
		}
		thost := hostOfURL(target)
		if thost == "" {
			return
		}
		lorg, torg := orgDomain(host), orgDomain(thost)
		// A redirect that ends on a trusted domain leads where the operator
		// trusts; a trusted host that redirects elsewhere does not.
		if torg == "" || torg == lorg || p.isProtected(thost) || p.trustedHost(thost) || lorg == sender {
			return
		}
		switch {
		case knownRedirectors[lorg]:
			// Nobody needs a search engine to link to a site, least of all
			// to their own; the sender's domain is no excuse here.
			h.add(host+" redirects to "+thost, a.ID)
			h.strong = true
		case torg != sender:
			// Mail service trackers lead back to the sender's own site.
			h.add(host+" redirects to "+thost, a.ID)
		}
	})
	return h
}

// embeddedURL returns an absolute URL carried in a query parameter.
func embeddedURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.RawQuery == "" {
		return ""
	}
	q := u.Query()
	for _, k := range redirectParams {
		for _, val := range q[k] {
			if d, err := url.QueryUnescape(val); err == nil && !strings.Contains(val, "://") {
				val = d
			}
			l := strings.ToLower(val)
			if strings.HasPrefix(l, "http://") || strings.HasPrefix(l, "https://") || strings.HasPrefix(l, "//") {
				return val
			}
		}
	}
	return ""
}

func hostOfURL(raw string) string {
	if strings.HasPrefix(raw, "//") {
		raw = "http:" + raw
	}
	u, err := url.Parse(raw)
	if err != nil {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(u.Hostname(), "."))
}

// senderOrg is the organisational domain of the From address.
func senderOrg(v *view) string {
	for _, a := range v.of(core.ArtifactEmail) {
		if a.Location == "header.From" {
			if d := emailDomain(a); d != "" {
				return orgDomain(d)
			}
		}
	}
	return ""
}

// identityProviders are hosts of OAuth authorization endpoints that
// consent phishing sends people to.
var identityProviders = map[string]bool{
	"login.microsoftonline.com": true, "login.microsoft.com": true, "login.live.com": true,
	"accounts.google.com": true, "github.com": true, "slack.com": true, "login.salesforce.com": true,
	"auth.atlassian.com": true, "www.dropbox.com": true, "appleid.apple.com": true,
}

var riskyScope = regexp.MustCompile(`(?i)mail\.|files\.|offline_access|full_access|gmail|drive|https://mail\.google\.com|repo\b|user\.readwrite|sites\.|directory\.`)

func isOAuthAuthorize(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || !identityProviders[strings.ToLower(u.Hostname())] {
		return false
	}
	path := strings.ToLower(u.Path)
	return strings.Contains(path, "authorize") || strings.Contains(path, "/oauth") || strings.Contains(path, "/o/oauth2")
}

func (p *Plugin) oauthConsent(v *view) hit {
	var h hit
	v.urls(func(a core.Artifact, host string) {
		raw := urlTarget(a)
		if !isOAuthAuthorize(raw) {
			return
		}
		u, _ := url.Parse(raw)
		q := u.Query()
		scope := q.Get("scope")
		if !riskyScope.MatchString(scope) {
			return
		}
		item := host + " asks for " + scope
		if r := q.Get("redirect_uri"); r != "" {
			item += ", answers go to " + hostOfURL(r)
		}
		h.add(item, a.ID)
	})
	return h
}

var (
	deviceLoginRe = regexp.MustCompile(`microsoft\.com/devicelogin|aka\.ms/devicelogin|login\.microsoftonline\.com/common/oauth2/deviceauth|github\.com/login/device|google\.com/device|amazon\.com/code|/device(?:login|auth|code)\b`)
	deviceCodeRe  = regexp.MustCompile(`\b(?:code|enter)\b[^.\n]{0,40}?\b([a-z0-9]{4}-?[a-z0-9]{4,5})\b`)
)

func (p *Plugin) deviceCode(v *view) hit {
	var h hit
	var all strings.Builder
	var ids []string
	for _, t := range v.texts() {
		all.WriteString(t.text + "\n")
		if t.id != "" {
			ids = append(ids, t.id)
		}
	}
	for _, a := range v.of(core.ArtifactURL) {
		all.WriteString(strings.ToLower(urlTarget(a)) + "\n")
	}
	text := all.String()
	login := deviceLoginRe.FindString(text)
	if login == "" {
		return h
	}
	if m := deviceCodeRe.FindStringSubmatch(text); m != nil && hasLetterAndDigitOrDash(m[1]) {
		h.add(login+" with code "+strings.ToUpper(m[1]), ids...)
	}
	return h
}

func hasLetterAndDigitOrDash(s string) bool {
	return strings.ContainsAny(s, "-0123456789") && strings.IndexFunc(s, unicode.IsLetter) >= 0
}

func (p *Plugin) calendarLure(v *view) hit {
	var h hit
	for _, t := range v.of(core.ArtifactText) {
		if t.Attrs["calendar"] != "true" {
			continue
		}
		var ext string
		var ids []string
		for _, a := range v.of(core.ArtifactURL) {
			if a.Location != t.Location {
				continue
			}
			host := urlHost(a)
			if host == "" || p.isProtected(host) || p.trustedHost(host) {
				continue
			}
			ext = host
			ids = append(ids, a.ID)
		}
		if ext == "" {
			continue
		}
		folded := foldText(t.Value)
		var found []string
		for _, ph := range p.urgency {
			if containsPhrase(folded, ph) {
				found = append(found, "\""+ph+"\"")
			}
		}
		if len(found) > 0 {
			h.add("invitation links to "+ext+" with "+strings.Join(found, ", "), append(ids, t.ID)...)
		}
	}
	return h
}

func (p *Plugin) pdfLinkOnly(v *view) hit {
	var h hit
	letters := map[string]int{}
	for _, a := range v.of(core.ArtifactText) {
		if strings.HasPrefix(a.Location, "attachment:") {
			for _, r := range a.Value {
				if unicode.IsLetter(r) {
					letters[a.Location]++
				}
			}
		}
	}
	v.attachments(func(a core.Artifact) {
		if a.Attrs["detected_type"] != "application/pdf" || attrInt(a, "pdf_links")+attrInt(a, "pdf_images") == 0 {
			return
		}
		loc := "attachment:" + a.Value
		if letters[loc] >= 200 {
			return
		}
		for _, u := range v.of(core.ArtifactURL) {
			if u.Location != loc && !strings.HasPrefix(u.Location, "qr:"+a.Value) {
				continue
			}
			host := urlHost(u)
			if host == "" || p.isProtected(host) || p.trustedHost(host) {
				continue
			}
			h.add(a.Value+" ("+strconv.Itoa(letters[loc])+" letters) leads to "+host, a.ID, u.ID)
			return
		}
	})
	return h
}
