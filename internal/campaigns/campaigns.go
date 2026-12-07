package campaigns

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/mail"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"golang.org/x/net/publicsuffix"
	"golang.org/x/text/unicode/norm"

	"scalemail/internal/core"
	"scalemail/internal/store"
)

// Campaign clustering: related messages of a window, grouped and described
// from stored data only, without a model.
//
// Messages are linked when they share a sender address, a link host or a
// normalised subject; linked messages form one campaign (connected
// components). Two kinds of key are deliberately weaker:
//
//   - The sender's organisational domain is shown, not linked on: a shared
//     mail provider, a compromised hosting domain or one attacker domain
//     used for many unrelated lures would chain everything into one cluster.
//   - The set of rules fired links only messages that nothing else links
//     (left-over single messages with the same technique), for the same
//     reason: AUTH-NO-AUTH alone would join every campaign.
//
// Domains the company context lists (own, partners, services, trusted) and
// a few shared platforms are never keys, so a spoofed or hijacked partner
// address does not pull genuine partner mail into a campaign. Accepted
// messages (below the tag threshold) link only by sender address and link
// domain, and join a campaign only through a flagged message; clusters of
// accepted mail alone are not Flagged.

// Techniques, in display order. The vocabulary is fixed: the console has an
// icon for each.
const (
	TechQR          = "qr_code"
	TechPDFLink     = "pdf_link"
	TechHTMLAttach  = "html_attachment"
	TechArchive     = "archive"
	TechExecutable  = "executable"
	TechPasteRun    = "paste_and_run"
	TechDeviceCode  = "device_code"
	TechConsent     = "oauth_consent"
	TechCallback    = "callback_phone"
	TechCalendar    = "calendar_lure"
	TechForm        = "html_form"
	TechRedirect    = "redirect"
	TechLookalike   = "lookalike"
	TechDisplayName = "display_name_spoof"
	TechNewDomain   = "new_domain"
	TechDMARCFail   = "dmarc_fail"
	TechSPFFail     = "spf_fail"
	TechIOC         = "ioc_feed"
	TechPageCheck   = "page_check"
	TechInjection   = "prompt_injection"
)

// Techniques lists every technique in display order.
var Techniques = []string{
	TechQR, TechPDFLink, TechHTMLAttach, TechArchive, TechExecutable, TechPasteRun, TechDeviceCode,
	TechConsent, TechCallback, TechCalendar, TechForm, TechRedirect, TechLookalike, TechDisplayName,
	TechNewDomain, TechDMARCFail, TechSPFFail, TechIOC, TechPageCheck, TechInjection,
}

// ruleTechnique maps rule IDs to techniques. A key ending in "-" matches
// every rule with that prefix.
var ruleTechnique = map[string]string{
	"HEUR-QR-URL":                       TechQR,
	"HEUR-PDF-LINK-ONLY":                TechPDFLink,
	"HEUR-HTML-ATTACHMENT":              TechHTMLAttach,
	"HEUR-HTML-SMUGGLING":               TechHTMLAttach,
	"HEUR-ATTACHMENT-SCRIPT":            TechHTMLAttach,
	"HEUR-SCRIPT-OBFUSCATED":            TechHTMLAttach,
	"HEUR-ATTACHMENT-REDIRECT":          TechHTMLAttach,
	"HEUR-ARCHIVE-":                     TechArchive,
	"HEUR-ATTACHMENT-ENCRYPTED-ARCHIVE": TechArchive,
	"HEUR-ATTACHMENT-RISKY-CONTAINER":   TechArchive,
	"HEUR-ATTACHMENT-EXECUTABLE":        TechExecutable,
	"HEUR-ATTACHMENT-DOUBLE-EXT":        TechExecutable,
	"HEUR-ATTACHMENT-MACRO":             TechExecutable,
	"HEUR-ATTACHMENT-TYPE-MISMATCH":     TechExecutable,
	"HEUR-PASTE-AND-RUN":                TechPasteRun,
	"HEUR-SCRIPT-CLIPBOARD":             TechPasteRun,
	"PAGE-PASTE-AND-RUN":                TechPasteRun,
	"PAGE-FAKE-CAPTCHA":                 TechPasteRun,
	"HEUR-DEVICE-CODE":                  TechDeviceCode,
	"HEUR-OAUTH-CONSENT":                TechConsent,
	"HEUR-CALLBACK-PHONE":               TechCallback,
	"HEUR-CALENDAR-LURE":                TechCalendar,
	"HEUR-HTML-FORM":                    TechForm,
	"HEUR-URL-REDIRECT":                 TechRedirect,
	"HEUR-URL-SHORTENER":                TechRedirect,
	"PAGE-REDIRECT-CHAIN":               TechRedirect,
	"HEUR-LOOKALIKE-":                   TechLookalike,
	"HEUR-LOOKALIKE":                    TechLookalike,
	"HEUR-DISPLAY-NAME-SPOOF":           TechDisplayName,
	"DOMAIN-NEW-":                       TechNewDomain,
	"AUTH-DMARC-":                       TechDMARCFail,
	"AUTH-SPF-FAIL":                     TechSPFFail,
	"IOC-":                              TechIOC,
	"PAGE-CREDENTIAL-FORM":              TechPageCheck,
	"PAGE-DOWNLOAD-SCRIPT":              TechPageCheck,
	"PAGE-LLM-PHISHING":                 TechPageCheck,
	"LLM-INJECTION-ATTEMPT":             TechInjection,
	"PAGE-LLM-INJECTION":                TechInjection,
}

func techniqueOfRule(id string) string {
	if t, ok := ruleTechnique[id]; ok {
		return t
	}
	for k, t := range ruleTechnique {
		if strings.HasSuffix(k, "-") && strings.HasPrefix(id, k) {
			return t
		}
	}
	return ""
}

// accountTopics are the values heuristics writes into topic.account.
var accountTopics = []string{"reset", "signin", "code", "expiry", "verify", "suspension", "bank-change", "payment"}

// sharedPlatforms host pages for anybody; a link to one says nothing about
// who sent the mail, so they never link messages.
var sharedPlatforms = []string{
	"google.com", "microsoft.com", "microsoftonline.com", "office.com", "office365.com", "live.com",
	"sharepoint.com", "onedrive.com", "dropbox.com", "box.com", "github.com", "w3.org", "apple.com",
	"amazonaws.com", "cloudfront.net", "windows.net", "gmail.com", "outlook.com", "yahoo.com",
}

// newDomainDays: a domain registered fewer days ago counts as new.
const newDomainDays = 30

// Limits of one campaign's lists.
const (
	maxListed       = 5
	maxCampaignRule = 8
	maxSubjects     = 3
	maxLookalikes   = 3
	// MaxSubjectRunes is how much of a subject is kept.
	MaxSubjectRunes = 120
)

// Lookalike is a domain from the mail and the listed domain it imitates.
type Lookalike struct {
	Domain   string `json:"domain"`
	Imitates string `json:"imitates"`
}

// DomainAge is the newest domain the domain-age plugin saw.
type DomainAge struct {
	Domain  string `json:"domain"`
	AgeDays int    `json:"age_days"`
}

// CampaignRule is a rule and how many messages of the campaign fired it.
type CampaignRule struct {
	RuleID string `json:"rule_id"`
	Count  int    `json:"count"`
}

// Counts are a campaign's messages by verdict. Delivered is accepted
// mail; tagged mail is delivered too, with a warning in the subject.
type Counts struct {
	Rejected    int `json:"rejected"`
	Quarantined int `json:"quarantined"`
	Tagged      int `json:"tagged"`
	Delivered   int `json:"delivered"`
}

// Campaign is one cluster and its facts. Every address, host name and rule
// ID in it passed a check; subjects are cleaned to one line. Senders and
// subjects are still attacker-written text.
type Campaign struct {
	// ID is a hash of the key of the campaign's oldest message, so it stays
	// the same while the campaign grows within a window.
	ID          string    `json:"id"`
	Description string    `json:"description"`
	Messages    int       `json:"messages"`
	Recipients  int       `json:"recipients"`
	FirstSeen   time.Time `json:"first_seen"`
	LastSeen    time.Time `json:"last_seen"`
	Counts      Counts    `json:"counts"`
	// GotThrough is Tagged + Delivered: mail that reached a mailbox.
	GotThrough int `json:"got_through"`
	Held       int `json:"held"` // in quarantine now
	// Flagged is false for a cluster of accepted messages only.
	Flagged          bool           `json:"-"`
	Senders          []string       `json:"senders"`
	SendersTotal     int            `json:"senders_total"`
	SenderDomains    []string       `json:"sender_domains"`
	LinkDomains      []string       `json:"link_domains"`
	LinkDomainsTotal int            `json:"link_domains_total"`
	Techniques       []string       `json:"techniques"`
	Lookalikes       []Lookalike    `json:"lookalikes"`
	NewestDomain     *DomainAge     `json:"newest_domain,omitempty"`
	Rules            []CampaignRule `json:"rules"`
	AccountTopics    []string       `json:"account_topics"`
	Subjects         []string       `json:"subjects"`
	// GroupedBy names the keys that linked the messages: sender,
	// link_domain, subject, rules.
	GroupedBy []string `json:"grouped_by"`
	// MessageIDs are the members, newest first.
	MessageIDs []string `json:"-"`
}

var (
	addrLocal  = regexp.MustCompile(`^[a-z0-9!#$%&'*+/=?^_{|}~.-]{1,64}$`)
	evidenceLA = regexp.MustCompile(`^(\S+) looks like (\S+?),? `)
)

// ValidAddress returns the address in lower case with an ASCII domain if it
// is a plain local@host address, and false otherwise.
func ValidAddress(s string) (string, bool) {
	s = strings.ToLower(strings.Trim(strings.TrimSpace(s), "<>"))
	i := strings.LastIndexByte(s, '@')
	if i < 1 {
		return "", false
	}
	local, host := s[:i], s[i+1:]
	if !addrLocal.MatchString(local) || strings.HasPrefix(local, ".") || strings.HasSuffix(local, ".") || strings.Contains(local, "..") {
		return "", false
	}
	d, ok := ValidDomain(host)
	if !ok {
		return "", false
	}
	return local + "@" + d, true
}

// OrgDomain is the registrable domain of a valid host name.
func OrgDomain(host string) string {
	reg, err := publicsuffix.EffectiveTLDPlusOne(host)
	if err != nil {
		return host
	}
	return reg
}

// SanitizeSubject keeps a subject on one line, without control, format
// (zero-width, bidi) or private-use characters, white space collapsed, at
// most MaxSubjectRunes runes.
func SanitizeSubject(s string) string {
	var b strings.Builder
	space := false
	for _, r := range s {
		switch {
		case unicode.Is(unicode.Cf, r), unicode.Is(unicode.Co, r), r == utf8.RuneError:
			continue
		case unicode.IsControl(r) || unicode.IsSpace(r):
			space = b.Len() > 0
			continue
		}
		if space {
			b.WriteByte(' ')
			space = false
		}
		b.WriteRune(r)
	}
	out := b.String()
	if utf8.RuneCountInString(out) > MaxSubjectRunes {
		out = strings.TrimRight(string([]rune(out)[:MaxSubjectRunes-3]), " ") + "..."
	}
	return out
}

var subjectPrefix = regexp.MustCompile(`^(\s*(re|fw|fwd|aw|wg|sv|tr|\[suspicious\])\s*:?\s*)+`)

// NormalizeSubject is the subject as a grouping key: lower case, NFKC,
// reply and forward prefixes removed, words with digits (ticket and invoice
// numbers, dates) and punctuation dropped. It returns "" when fewer than
// three words or twelve letters are left, which would link unrelated mail.
func NormalizeSubject(s string) string {
	s = strings.ToLower(norm.NFKC.String(s))
	s = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, s)
	s = subjectPrefix.ReplaceAllString(s, "")
	var words []string
	letters := 0
	for _, tok := range strings.Fields(s) {
		if strings.IndexFunc(tok, unicode.IsDigit) >= 0 || strings.ContainsRune(tok, '@') {
			continue
		}
		w := strings.Map(func(r rune) rune {
			if unicode.IsLetter(r) {
				return r
			}
			return -1
		}, tok)
		if w == "" || utf8.RuneCountInString(w) > 30 {
			continue
		}
		words = append(words, w)
		letters += utf8.RuneCountInString(w)
	}
	if len(words) < 3 || letters < 12 {
		return ""
	}
	return strings.Join(words, " ")
}

// listedDomains is every domain of the company context, as host names.
func listedDomains(org *core.OrgContext) []string {
	if org == nil {
		return nil
	}
	var out []string
	add := func(ds []string) {
		for _, d := range ds {
			if a, ok := ValidDomain(d); ok {
				out = append(out, a)
			}
		}
	}
	add(org.Domains)
	add(org.TrustedDomains)
	for _, p := range org.Partners {
		add(p.Domains)
	}
	for _, s := range org.Services {
		add(s.Domains)
	}
	return out
}

func underAny(host string, domains []string) bool {
	org := OrgDomain(host)
	for _, d := range domains {
		// A listed subdomain (login.corp.test) covers its organisation.
		if host == d || strings.HasSuffix(host, "."+d) || OrgDomain(d) == org {
			return true
		}
	}
	return false
}

// row is what clustering derives from one stored message.
type row struct {
	m          *store.Message
	flagged    bool
	sender     string // valid address or ""
	senderHost string
	senderOrg  string
	senderKey  bool // the sender address links messages
	links      []string
	linkKeys   []string
	subjectKey string
	rules      []string // rules with a score, sorted
}

func senderOf(m *store.Message) string {
	if a, err := mail.ParseAddress(m.HeaderFrom); err == nil {
		if v, ok := ValidAddress(a.Address); ok {
			return v
		}
	}
	if v, ok := ValidAddress(m.MailFrom); ok {
		return v
	}
	return ""
}

func linkHost(a store.Artifact) string {
	v := a.Normalized
	if v == "" {
		v = a.Value
	}
	if e := a.Attrs["effective"]; e != "" {
		v = e
	}
	u, err := url.Parse(strings.TrimSpace(v))
	if err != nil || u.Host == "" {
		return ""
	}
	h, ok := ValidDomain(u.Hostname())
	if !ok {
		return ""
	}
	return h
}

func newRow(m *store.Message, listed []string) row {
	r := row{m: m}
	r.flagged = m.Disposition == "tag" || m.Disposition == "quarantine" || m.Disposition == "reject"
	r.sender = senderOf(m)
	if r.sender != "" {
		r.senderHost = r.sender[strings.LastIndexByte(r.sender, '@')+1:]
		r.senderOrg = OrgDomain(r.senderHost)
		r.senderKey = !underAny(r.senderHost, listed)
	}
	seen := map[string]bool{}
	for _, a := range m.Artifacts {
		if a.Type != "url" {
			continue
		}
		h := linkHost(a)
		if h == "" || seen[h] {
			continue
		}
		seen[h] = true
		r.links = append(r.links, h)
		// The full host, not its organisation: one attacker domain often
		// serves unrelated lures from different subdomains.
		if !underAny(h, listed) && !underAny(OrgDomain(h), sharedPlatforms) {
			if k := strings.TrimPrefix(h, "www."); !slices.Contains(r.linkKeys, k) {
				r.linkKeys = append(r.linkKeys, k)
			}
		}
	}
	if r.flagged {
		r.subjectKey = NormalizeSubject(m.Subject)
	}
	for _, f := range m.Findings {
		if f.Score > 0 && ValidRuleID(f.RuleID) && !slices.Contains(r.rules, f.RuleID) {
			r.rules = append(r.rules, f.RuleID)
		}
	}
	slices.Sort(r.rules)
	return r
}

type key struct{ kind, val string }

func (r row) keys() []key {
	var ks []key
	if r.senderKey {
		ks = append(ks, key{"sender", r.sender})
	}
	for _, l := range r.linkKeys {
		ks = append(ks, key{"link_domain", l})
	}
	if r.subjectKey != "" {
		ks = append(ks, key{"subject", r.subjectKey})
	}
	return ks
}

type unionFind []int

func (u unionFind) find(i int) int {
	for u[i] != i {
		u[i] = u[u[i]]
		i = u[i]
	}
	return i
}

func (u unionFind) union(a, b int) {
	ra, rb := u.find(a), u.find(b)
	if ra != rb {
		u[max(ra, rb)] = min(ra, rb)
	}
}

// Cluster groups the messages into campaigns, ranked by risk: flagged
// before accepted-only clusters, then by mail that got through, then by
// size, then by last sighting. org may be nil.
func Cluster(msgs []store.Message, org *core.OrgContext) []Campaign {
	listed := listedDomains(org)
	rows := make([]row, len(msgs))
	for i := range msgs {
		rows[i] = newRow(&msgs[i], listed)
	}
	uf := make(unionFind, len(rows))
	for i := range uf {
		uf[i] = i
	}
	grouped := map[int]map[string]bool{}
	link := func(i, j int, kind string) {
		uf.union(i, j)
		for _, k := range []int{i, j} {
			if grouped[k] == nil {
				grouped[k] = map[string]bool{}
			}
			grouped[k][kind] = true
		}
	}
	// Accepted messages may only join through a flagged one, so keys are
	// linked in two passes: flagged messages among themselves, then each
	// accepted message to the flagged owner of its key, else to the first
	// accepted message with it.
	flaggedOwner := map[key]int{}
	for i, r := range rows {
		if !r.flagged {
			continue
		}
		for _, k := range r.keys() {
			if j, ok := flaggedOwner[k]; ok {
				link(i, j, k.kind)
			} else {
				flaggedOwner[k] = i
			}
		}
	}
	acceptedOwner := map[key]int{}
	for i, r := range rows {
		if r.flagged {
			continue
		}
		for _, k := range r.keys() {
			if j, ok := flaggedOwner[k]; ok {
				link(i, j, k.kind)
			} else if j, ok := acceptedOwner[k]; ok {
				link(i, j, k.kind)
			} else {
				acceptedOwner[k] = i
			}
		}
	}
	// Left-over flagged singles with the same rules are one technique.
	size := map[int]int{}
	for i := range rows {
		size[uf.find(i)]++
	}
	byRules := map[string]int{}
	ruleKey := map[int]string{}
	for i, r := range rows {
		if !r.flagged || size[uf.find(i)] != 1 || len(r.rules) == 0 {
			continue
		}
		k := strings.Join(r.rules, " ")
		ruleKey[i] = k
		if j, ok := byRules[k]; ok {
			link(i, j, "rules")
		} else {
			byRules[k] = i
		}
	}

	members := map[int][]int{}
	var roots []int
	for i := range rows {
		root := uf.find(i)
		if members[root] == nil {
			roots = append(roots, root)
		}
		members[root] = append(members[root], i)
	}
	out := make([]Campaign, 0, len(roots))
	for _, root := range roots {
		c := describe(rows, members[root], grouped)
		c.ID = campaignID(rows, members[root], ruleKey)
		out = append(out, c)
	}
	slices.SortStableFunc(out, func(a, b Campaign) int {
		if a.Flagged != b.Flagged {
			if a.Flagged {
				return -1
			}
			return 1
		}
		if c := cmp.Compare(b.GotThrough, a.GotThrough); c != 0 {
			return c
		}
		if c := cmp.Compare(b.Messages, a.Messages); c != 0 {
			return c
		}
		if c := b.LastSeen.Compare(a.LastSeen); c != 0 {
			return c
		}
		return strings.Compare(a.ID, b.ID)
	})
	return out
}

// campaignID hashes the first key of the oldest message. Every message
// with a key is in the campaign of that key, so no two campaigns share it,
// and new messages joining the campaign do not change it.
func campaignID(rows []row, idx []int, ruleKey map[int]string) string {
	oldest := idx[0]
	for _, i := range idx[1:] {
		a, b := rows[i].m, rows[oldest].m
		if a.ReceivedAt.Before(b.ReceivedAt) || (a.ReceivedAt.Equal(b.ReceivedAt) && a.ID < b.ID) {
			oldest = i
		}
	}
	k := "message:" + rows[oldest].m.ID
	if ks := rows[oldest].keys(); len(ks) > 0 {
		k = ks[0].kind + ":" + ks[0].val
	} else if rk := ruleKey[oldest]; rk != "" {
		k = "rules:" + rk
	}
	sum := sha256.Sum256([]byte(k))
	return hex.EncodeToString(sum[:6])
}

// counter keeps first-seen order and counts, for "most frequent first".
type counter struct {
	order []string
	n     map[string]int
}

func (c *counter) add(s string) {
	if s == "" {
		return
	}
	if c.n == nil {
		c.n = map[string]int{}
	}
	if c.n[s] == 0 {
		c.order = append(c.order, s)
	}
	c.n[s]++
}

func (c *counter) top(k int) []string {
	out := slices.Clone(c.order)
	slices.SortStableFunc(out, func(a, b string) int { return cmp.Compare(c.n[b], c.n[a]) })
	if k > 0 && len(out) > k {
		out = out[:k]
	}
	if out == nil {
		out = []string{}
	}
	return out
}

func describe(rows []row, idx []int, grouped map[int]map[string]bool) Campaign {
	c := Campaign{
		Lookalikes: []Lookalike{}, Techniques: []string{}, AccountTopics: []string{},
		Rules: []CampaignRule{}, GroupedBy: []string{},
	}
	var senders, senderOrgs, links, subjects, rules counter
	rcpts := map[string]bool{}
	techs := map[string]bool{}
	topics := map[string]bool{}
	kinds := map[string]bool{}
	type member struct {
		at time.Time
		id string
	}
	var ms []member
	for _, i := range idx {
		r := rows[i]
		m := r.m
		ms = append(ms, member{m.ReceivedAt, m.ID})
		c.Messages++
		if c.FirstSeen.IsZero() || m.ReceivedAt.Before(c.FirstSeen) {
			c.FirstSeen = m.ReceivedAt
		}
		if m.ReceivedAt.After(c.LastSeen) {
			c.LastSeen = m.ReceivedAt
		}
		switch m.Disposition {
		case "accept":
			c.Counts.Delivered++
		case "tag":
			c.Counts.Tagged++
		case "quarantine":
			c.Counts.Quarantined++
		case "reject":
			c.Counts.Rejected++
		}
		if m.State == store.StateHeld {
			c.Held++
		}
		c.Flagged = c.Flagged || r.flagged
		for _, rc := range m.RcptTo {
			rcpts[strings.ToLower(strings.TrimSpace(rc))] = true
		}
		senders.add(r.sender)
		senderOrgs.add(r.senderOrg)
		for _, l := range r.links {
			links.add(l)
		}
		subjects.add(SanitizeSubject(m.Subject))
		for k := range grouped[i] {
			kinds[k] = true
		}
		for _, id := range r.rules {
			rules.add(id)
			if t := techniqueOfRule(id); t != "" {
				techs[t] = true
			}
		}
		for _, f := range m.Findings {
			if !strings.HasPrefix(f.RuleID, "HEUR-LOOKALIKE") || len(c.Lookalikes) >= maxLookalikes {
				continue
			}
			if mm := evidenceLA.FindStringSubmatch(f.Evidence); mm != nil {
				d, ok1 := ValidDomain(mm[1])
				of, ok2 := ValidDomain(mm[2])
				la := Lookalike{Domain: d, Imitates: of}
				if ok1 && ok2 && d != of && !slices.Contains(c.Lookalikes, la) {
					c.Lookalikes = append(c.Lookalikes, la)
				}
			}
		}
		for _, a := range m.Artifacts {
			switch {
			case a.Type == "qr", a.Type == "url" && strings.HasPrefix(a.Location, "qr:"):
				techs[TechQR] = true
			case a.Type == "url" && strings.HasPrefix(a.Location, "attachment:") && strings.HasSuffix(strings.ToLower(a.Location), ".pdf"):
				techs[TechPDFLink] = true
			}
		}
		ann := m.Annotations
		for _, k := range strings.Split(ann["topic.account"], ",") {
			if k = strings.TrimSpace(k); slices.Contains(accountTopics, k) {
				topics[k] = true
			}
		}
		if ann["auth.dmarc"] == "fail" {
			techs[TechDMARCFail] = true
		}
		if ann["auth.spf"] == "fail" {
			techs[TechSPFFail] = true
		}
		if days, err := strconv.Atoi(ann["domain.age.min_days"]); err == nil && days >= 0 {
			if d, ok := ValidDomain(ann["domain.newest"]); ok && (c.NewestDomain == nil || days < c.NewestDomain.AgeDays) {
				c.NewestDomain = &DomainAge{Domain: d, AgeDays: days}
			}
			if days < newDomainDays {
				techs[TechNewDomain] = true
			}
		}
	}
	slices.SortFunc(ms, func(a, b member) int {
		if c := b.at.Compare(a.at); c != 0 {
			return c
		}
		return strings.Compare(b.id, a.id)
	})
	for _, m := range ms {
		c.MessageIDs = append(c.MessageIDs, m.id)
	}
	c.GotThrough = c.Counts.Delivered + c.Counts.Tagged
	c.Recipients = len(rcpts)
	c.Senders = senders.top(maxListed)
	c.SendersTotal = len(senders.order)
	c.SenderDomains = senderOrgs.top(maxListed)
	c.LinkDomains = links.top(maxListed)
	c.LinkDomainsTotal = len(links.order)
	c.Subjects = subjects.top(maxSubjects)
	for _, id := range rules.top(maxCampaignRule) {
		c.Rules = append(c.Rules, CampaignRule{RuleID: id, Count: rules.n[id]})
	}
	if len(c.Lookalikes) > 0 {
		techs[TechLookalike] = true
	}
	for _, t := range Techniques {
		if techs[t] {
			c.Techniques = append(c.Techniques, t)
		}
	}
	for _, t := range accountTopics {
		if topics[t] {
			c.AccountTopics = append(c.AccountTopics, t)
		}
	}
	for _, k := range []string{"sender", "link_domain", "subject", "rules"} {
		if kinds[k] {
			c.GroupedBy = append(c.GroupedBy, k)
		}
	}
	c.Description = Describe(c)
	return c
}

// topicPhrase words the account topic as the lure.
var topicPhrase = map[string]string{
	"reset": "a fake password reset", "signin": "a fake sign-in notice", "code": "a one-time code lure",
	"expiry": "a fake password expiry notice", "verify": "a fake account verification", "suspension": "an account suspension threat",
	"bank-change": "a change of bank details", "payment": "a payment request",
}

// techWhere says where the lure sits, after a topic phrase.
var techWhere = map[string]string{
	TechQR: "in a QR code", TechPDFLink: "behind a PDF link", TechHTMLAttach: "in an HTML attachment",
	TechArchive: "in an archive", TechCalendar: "in a calendar invitation", TechRedirect: "through a redirect",
}

// techNoun names the technique when there is no topic.
var techNoun = map[string]string{
	TechQR: "a link in a QR code", TechPDFLink: "a PDF that only holds a link", TechHTMLAttach: "an HTML attachment with script",
	TechArchive: "an archive attachment", TechExecutable: "an executable attachment", TechPasteRun: "paste and run instructions",
	TechDeviceCode: "a device code request", TechConsent: "an app consent request", TechCallback: "a phone number to call",
	TechCalendar: "a calendar invitation", TechForm: "a form in the mail", TechRedirect: "a redirecting link",
	TechDisplayName: "a colleague's display name", TechIOC: "a link on an indicator feed", TechPageCheck: "a phishing page",
	TechInjection: "text aimed at AI filters", TechLookalike: "a look-alike domain", TechNewDomain: "a newly registered domain",
	TechDMARCFail: "a forged sender address",
}

// Describe is one sentence about the campaign from its facts, for example
// "x@evil.test sent 12 messages to 5 recipients with a fake password reset
// in a QR code; 2 were delivered".
func Describe(c Campaign) string {
	var b strings.Builder
	switch {
	case len(c.Senders) > 0:
		b.WriteString(c.Senders[0])
		if n := c.SendersTotal - 1; n > 0 {
			fmt.Fprintf(&b, " and %d other %s", n, plural(n, "sender", "senders"))
		}
	case len(c.SenderDomains) > 0:
		b.WriteString(c.SenderDomains[0])
	default:
		b.WriteString("An unknown sender")
	}
	fmt.Fprintf(&b, " sent %d %s to %d %s", c.Messages, plural(c.Messages, "message", "messages"),
		c.Recipients, plural(c.Recipients, "recipient", "recipients"))
	topic := ""
	for _, t := range c.AccountTopics {
		if p, ok := topicPhrase[t]; ok {
			topic = p
			break
		}
	}
	if topic != "" {
		b.WriteString(" with " + topic)
		for _, t := range c.Techniques {
			if w, ok := techWhere[t]; ok {
				b.WriteString(" " + w)
				break
			}
		}
	} else {
		for _, t := range c.Techniques {
			if n, ok := techNoun[t]; ok {
				b.WriteString(" with " + n)
				break
			}
		}
	}
	if len(c.Lookalikes) > 0 {
		b.WriteString(", imitating " + c.Lookalikes[0].Imitates)
	}
	switch {
	case c.GotThrough == 0:
		b.WriteString("; none got through")
	case c.GotThrough == c.Messages && c.Messages > 1:
		b.WriteString("; all were delivered")
	default:
		fmt.Fprintf(&b, "; %d %s delivered", c.GotThrough, plural(c.GotThrough, "was", "were"))
	}
	if c.Counts.Tagged > 0 && c.GotThrough > 0 {
		fmt.Fprintf(&b, " (%d tagged)", c.Counts.Tagged)
	}
	return b.String()
}

func plural(n int, one, many string) string {
	if n == 1 {
		return one
	}
	return many
}
