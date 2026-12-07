// Package heuristics is the built-in heuristics plugin: rules for mail that
// is technically valid but written to deceive (impersonation, look-alike
// domains, misleading links, dangerous attachments, text hidden from the
// reader). It reads only the artifacts of the extractors and the normalizer
// and the top-level header, and makes no network requests.
//
// Every rule has its own ID, can be switched off with `disable` and given
// another score with `scores`. Each rule gives at most one finding per
// message, whatever the number of matches, so that a rule's weight is the
// same for a message with one bad link and for one with fifty.
package heuristics

import (
	"context"
	"fmt"
	"slices"
	"strings"

	"scalemail/internal/core"
	"scalemail/internal/orgctx"
	"scalemail/internal/plugins"
	"scalemail/internal/plugins/normalize"
	"scalemail/internal/plugins/trust"
)

func init() {
	plugins.Register("heuristics", func(decode func(into any) error) (core.Plugin, error) {
		s := DefaultSettings()
		if err := decode(&s); err != nil {
			return nil, fmt.Errorf("heuristics settings: %w", err)
		}
		return New(s)
	})
}

// Settings is the "settings" block of the plugin entry.
type Settings struct {
	// ProtectedDomains are our own domains and those of close partners:
	// the targets of impersonation and look-alike domains. The company
	// context's domains are added to them.
	ProtectedDomains []string `yaml:"protected_domains"`
	// ProtectedNames are display names worth impersonating (executives,
	// the finance department). The names of the company context's people
	// are added to them.
	ProtectedNames []string `yaml:"protected_names"`
	// SuspiciousTLDs replaces the built-in list when given.
	SuspiciousTLDs []string `yaml:"suspicious_tlds"`
	// Shorteners are added to the built-in list of URL shorteners.
	Shorteners []string `yaml:"shorteners"`
	// UrgencyPhrases replaces the built-in list when given; matched case
	// insensitively on the body text and the subject.
	UrgencyPhrases []string `yaml:"urgency_phrases"`
	// UrgencyMinMatches is how many different phrases must occur. One
	// alone ("urgent") is ordinary business language.
	UrgencyMinMatches int `yaml:"urgency_min_matches"`
	// HiddenTextMinLetters is how much hidden text, counted in letters and
	// digits, is more than a newsletter preheader. Hidden text that
	// addresses a filter or a model fires regardless of length.
	HiddenTextMinLetters int `yaml:"hidden_text_min_letters"`
	// Disable lists rule IDs that do not run.
	Disable []string `yaml:"disable"`
	// Scores overrides the score of a rule. 0 keeps the finding but makes
	// it informational (no score).
	Scores map[string]int `yaml:"scores"`
}

func DefaultSettings() Settings {
	return Settings{
		SuspiciousTLDs:       slices.Clone(defaultSuspiciousTLDs),
		UrgencyPhrases:       slices.Clone(defaultUrgencyPhrases),
		UrgencyMinMatches:    2,
		HiddenTextMinLetters: 200,
	}
}

// Plugin is safe for concurrent use: it is read-only after New.
type Plugin struct {
	rules      []rule
	protected  []protectedDomain
	names      []string // normalized with normName
	tlds       map[string]bool
	shorteners map[string]bool
	urgency    []string
	urgencyMin int
	hiddenMin  int

	// From the company context, see org.go.
	org          *orgCache
	relatedMatch *Plugin
	related      map[string]related
	trusted      []string // trusted domains, see trustedHost
}

// rule is one heuristic. A rule with a strong variant (a password field
// rather than only a form) scores strongScore when check says so.
//
// wording marks rules that judge only what the text says (pressure
// phrases, a charge with a phone number). They do not run for a trusted
// sender (trust.sender, see internal/plugins/trust): an operator who lists
// a domain has said that its authenticated mail may use such words. Rules
// about what the message carries or where it leads always run.
type rule struct {
	id, title, desc string
	sev             core.Severity
	score           int
	strongSev       core.Severity
	strongScore     int
	wording         bool
	check           func(p *Plugin, v *view) hit
}

// hit is what a rule found in one message.
type hit struct {
	items  []string // evidence, one entry per match
	ids    []string // artifact IDs
	strong bool
}

func (h *hit) add(item string, ids ...string) {
	h.items = append(h.items, item)
	for _, id := range ids {
		if id != "" && !slices.Contains(h.ids, id) {
			h.ids = append(h.ids, id)
		}
	}
}

// New builds the plugin. Unknown rule IDs in disable or scores are errors:
// a typo would otherwise leave a rule silently active.
func New(s Settings) (*Plugin, error) {
	p := &Plugin{
		tlds:       map[string]bool{},
		shorteners: map[string]bool{},
		urgencyMin: max(s.UrgencyMinMatches, 1),
		hiddenMin:  max(s.HiddenTextMinLetters, 1),
		org:        &orgCache{},
	}
	known := map[string]bool{}
	for _, r := range allRules {
		known[r.id] = true
	}
	disabled := map[string]bool{}
	for _, id := range s.Disable {
		id = strings.ToUpper(strings.TrimSpace(id))
		if !known[id] {
			return nil, fmt.Errorf("heuristics: disable: unknown rule %q", id)
		}
		disabled[id] = true
	}
	scores := map[string]int{}
	for id, n := range s.Scores {
		uid := strings.ToUpper(strings.TrimSpace(id))
		if !known[uid] {
			return nil, fmt.Errorf("heuristics: scores: unknown rule %q", id)
		}
		if n < 0 || n > 100 {
			return nil, fmt.Errorf("heuristics: scores: %s: %d is outside 0..100", uid, n)
		}
		scores[uid] = n
	}
	for _, r := range allRules {
		if disabled[r.id] {
			continue
		}
		if n, ok := scores[r.id]; ok {
			r.score, r.strongScore = n, 0
			if n == 0 {
				r.sev, r.strongSev = core.SeverityInfo, 0
			} else {
				r.strongSev = 0 // one score for every variant
			}
		}
		p.rules = append(p.rules, r)
	}

	for _, d := range s.ProtectedDomains {
		pd, ok := newProtectedDomain(d)
		if !ok {
			return nil, fmt.Errorf("heuristics: protected_domains: %q is not a domain name", d)
		}
		p.protected = append(p.protected, pd)
	}
	for _, n := range s.ProtectedNames {
		if nn := normName(n); nn != "" {
			p.names = append(p.names, nn)
		}
	}
	for _, t := range s.SuspiciousTLDs {
		if u, _, ok := normalize.Domain(strings.TrimPrefix(strings.TrimSpace(t), ".")); ok {
			p.tlds[u] = true
		}
	}
	for _, list := range [][]string{builtinShorteners, s.Shorteners} {
		for _, h := range list {
			if u, _, ok := normalize.Domain(h); ok {
				p.shorteners[u] = true
			}
		}
	}
	for _, ph := range s.UrgencyPhrases {
		if ph = foldText(ph); ph != "" {
			p.urgency = append(p.urgency, ph)
		}
	}
	return p, nil
}

func (p *Plugin) Info() core.PluginInfo {
	info := core.PluginInfo{
		Name:        "heuristics",
		Version:     "1.0.0",
		Description: "Phishing heuristics on local data: impersonation, look-alike domains, misleading links, risky attachments, hidden text",
	}
	for _, r := range p.rules {
		desc := r.desc
		switch {
		case r.sev == core.SeverityInfo:
			desc += " Informational, no score."
		case r.strongScore > 0:
			desc += fmt.Sprintf(" Score %d, %d for the strong form.", effective(r.sev, r.score), effective(r.strongSev, r.strongScore))
		default:
			desc += fmt.Sprintf(" Score %d.", effective(r.sev, r.score))
		}
		info.Rules = append(info.Rules, core.RuleInfo{ID: r.id, Description: desc, DefaultSeverity: r.sev})
	}
	return info
}

func effective(sev core.Severity, score int) int {
	return core.Finding{Severity: sev, Score: score}.EffectiveScore()
}

// Evidence bounds: attacker-controlled values are cut and only a few
// matches are listed.
const (
	maxEvidenceItems = 5
	maxItemLen       = 200
	maxArtifactIDs   = 50
)

func (p *Plugin) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	p = p.withOrg(m.Org)
	v := newView(ctx, m)
	var d core.Delta
	// Set by the trust plugin, which runs after auth; when heuristics run
	// before it (phase cheap) nobody is trusted and every rule runs.
	trusted := m.Annotations[trust.AnnotationSender] == "true"
	skipped := 0
	for _, r := range p.rules {
		if err := ctx.Err(); err != nil {
			return core.Delta{}, err
		}
		if trusted && r.wording {
			skipped++
			continue
		}
		h := r.check(p, v)
		if len(h.items) == 0 {
			continue
		}
		f := core.Finding{RuleID: r.id, Severity: r.sev, Score: r.score, Title: r.title}
		if h.strong && r.strongSev != 0 {
			f.Severity, f.Score = r.strongSev, r.strongScore
		}
		f.Evidence = evidence(h.items)
		f.ArtifactIDs = h.ids[:min(len(h.ids), maxArtifactIDs)]
		d.Findings = append(d.Findings, f)
	}
	if err := v.err; err != nil {
		return core.Delta{}, err
	}
	d.Metrics = map[string]float64{"rules": float64(len(p.rules)), "fired": float64(len(d.Findings))}
	d.Annotations = languageAnnotations(v)
	if trusted {
		d.Metrics["skipped_trusted"] = float64(skipped)
	} else if kinds := accountTopic(v); kinds != "" {
		d.Annotations[AnnotationAccountTopic] = kinds
	}
	if len(d.Annotations) == 0 {
		d.Annotations = nil
	}
	return d, nil
}

func evidence(items []string) string {
	var seen []string
	for _, it := range items {
		it = clean(it, maxItemLen)
		if !slices.Contains(seen, it) {
			seen = append(seen, it)
		}
	}
	out := strings.Join(seen[:min(len(seen), maxEvidenceItems)], "; ")
	if n := len(seen) - maxEvidenceItems; n > 0 {
		out += fmt.Sprintf("; and %d more", n)
	}
	return out
}

// allRules is the catalogue in evaluation order. With tag at 5 and
// quarantine at 10: a strong signal of deception (impersonation, look-alike
// domain, password form, executable) scores 5 or 6 and tags on its own;
// medium signals with innocent explanations score 3 or 4; signals common
// in legitimate mail (shorteners, IDNs, Reply-To, urgency) score 2. Two
// strong or three medium signals reach quarantine; no single rule does.
var allRules = []rule{
	{id: "HEUR-DISPLAY-NAME-SPOOF", title: "Display name impersonates a protected person or domain",
		desc: "The From display name is a protected name, or names a protected domain or address, while the address is outside the protected domains.",
		sev:  core.SeverityCritical, check: (*Plugin).displayNameSpoof},
	{id: "HEUR-LOOKALIKE-DOMAIN", title: "Domain looks like a protected domain",
		desc: "A sender or link domain is close to a protected domain without being it: same confusable skeleton, small edit distance, same name under another suffix, or the protected domain used as labels of another domain.",
		sev:  core.SeverityCritical, check: (*Plugin).lookalikeDomain},
	{id: "HEUR-LOOKALIKE-PARTNER", title: "Domain looks like a partner's, a login service's or a trusted domain",
		desc: "A sender or link domain imitates a partner, service or trusted domain of the company context, by the same tests as HEUR-LOOKALIKE-DOMAIN.",
		sev:  core.SeverityCritical, check: (*Plugin).lookalikePartner},
	{id: "HEUR-REPLY-TO-MISMATCH", title: "Reply-To in another organisation than From",
		desc: "Replies go to an organisational domain other than the sender's (and not to a protected domain).",
		sev:  core.SeverityNotice, check: (*Plugin).replyToMismatch},
	{id: "HEUR-LINK-TEXT-MISMATCH", title: "Link text shows another domain than the link target",
		desc: "The visible text of an HTML link is a URL or host name in another organisational domain than where the link goes.",
		sev:  core.SeverityWarning, check: (*Plugin).linkTextMismatch},
	{id: "HEUR-URL-IP-HOST", title: "Link to a bare IP address",
		desc: "A URL uses an IP address (in any notation) instead of a host name.",
		sev:  core.SeverityWarning, check: (*Plugin).urlIPHost},
	{id: "HEUR-URL-USERINFO", title: "URL with user information before the host",
		desc: "A URL has text before an @ in its authority (https://bank.example@evil.test/), which makes the real host hard to see.",
		sev:  core.SeverityError, check: (*Plugin).urlUserinfo},
	{id: "HEUR-URL-PUNYCODE", title: "Link to an internationalized (punycode) host",
		desc: "A URL host has an internationalized label (xn--), the raw material of homograph attacks.",
		sev:  core.SeverityNotice, check: (*Plugin).urlPunycode},
	{id: "HEUR-URL-SHORTENER", title: "Link through a URL shortener",
		desc: "A URL goes through a known shortener, which hides the target from the reader and from link checks.",
		sev:  core.SeverityNotice, check: (*Plugin).urlShortener},
	{id: "HEUR-URL-SUSPICIOUS-TLD", title: "Link to a top-level domain popular with abuse",
		desc: "A URL host is under a top-level domain from the configured list.",
		sev:  core.SeverityNotice, check: (*Plugin).urlSuspiciousTLD},
	{id: "HEUR-ATTACHMENT-EXECUTABLE", title: "Executable attachment",
		desc: "An attachment is a program, script, shortcut or disk image, by name or by content.",
		sev:  core.SeverityCritical, score: 6, check: (*Plugin).attachmentExecutable},
	{id: "HEUR-ATTACHMENT-DOUBLE-EXT", title: "Attachment name hides its real extension",
		desc: "An executable attachment is named like a document (invoice.pdf.exe), or its name contains bidirectional control characters that reverse the extension.",
		sev:  core.SeverityError, check: (*Plugin).attachmentDoubleExt},
	{id: "HEUR-ATTACHMENT-TYPE-MISMATCH", title: "Attachment content does not match its declared type",
		desc: "The type detected from the content contradicts the declared Content-Type or the file name extension.",
		sev:  core.SeverityWarning, check: (*Plugin).attachmentTypeMismatch},
	{id: "HEUR-ATTACHMENT-MACRO", title: "Office document that can carry macros",
		desc: "An attachment is a macro-enabled Office file (docm, xlsm, ...) or a legacy binary Office file (doc, xls, ppt).",
		sev:  core.SeverityWarning, check: (*Plugin).attachmentMacro},
	{id: "HEUR-ATTACHMENT-ENCRYPTED-ARCHIVE", title: "Password-protected archive",
		desc: "A ZIP or RAR attachment is encrypted, so no scanner can look inside; detected from the archive headers.",
		sev:  core.SeverityError, check: (*Plugin).attachmentEncryptedArchive},
	{id: "HEUR-HTML-ATTACHMENT", title: "HTML or SVG attachment",
		desc: "An attachment is an HTML, SVG or MHTML file, which opens in a browser with local scripts and forms (HTML smuggling, local phishing pages).",
		sev:  core.SeverityWarning, check: (*Plugin).htmlAttachment},
	{id: "HEUR-QR-URL", title: "QR code with a link",
		desc: "An image carries a QR code with a URL, which moves the link to a phone and out of reach of link checks.",
		sev:  core.SeverityWarning, check: (*Plugin).qrURL},
	{id: "HEUR-URGENCY", title: "Pressure wording",
		desc: "The subject and body use several phrases that pressure the reader (credentials, payment, deadlines).",
		sev:  core.SeverityNotice, wording: true, check: (*Plugin).urgencyWording},
	{id: "HEUR-HTML-FORM", title: "Form in the message",
		desc: "The HTML body or an HTML attachment contains a form; the strong form has a password field.",
		sev:  core.SeverityWarning, strongSev: core.SeverityCritical, check: (*Plugin).htmlForm},
	{id: "HEUR-HIDDEN-TEXT", title: "Text hidden from the reader",
		desc: "The HTML body hides a lot of text from the reader (zero size, display:none, white on white); the strong form addresses a filter or a language model.",
		sev:  core.SeverityWarning, strongSev: core.SeverityCritical, check: (*Plugin).hiddenText},
}

// trustedHost says whether host is under a trusted domain of the company
// context. Link-reputation rules do not count such a link; that only keeps
// them from adding score, it never takes any away.
func (p *Plugin) trustedHost(host string) bool {
	_, ok := orgctx.Covers(host, p.trusted)
	return ok
}
