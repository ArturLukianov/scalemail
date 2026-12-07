package heuristics

import (
	"strings"
	"unicode"

	"scalemail/internal/core"
	"scalemail/internal/plugins/normalize"
)

// protectedDomain is a protected domain in every form the comparisons need.
type protectedDomain struct {
	name     string // canonical Unicode form
	ascii    string
	skel     string // skeleton of the whole name
	org      string // organisational domain
	orgSkel  string
	orgLabel string // skeleton of the organisational label ("corp" in corp.test)
}

func newProtectedDomain(d string) (protectedDomain, bool) {
	u, a, ok := normalize.Domain(d)
	if !ok || isIP(u) || !strings.Contains(u, ".") {
		return protectedDomain{}, false
	}
	org := orgDomain(u)
	orgSkel := normalize.Skeleton(org)
	label, _, _ := strings.Cut(orgSkel, ".")
	return protectedDomain{name: u, ascii: a, skel: normalize.Skeleton(u), org: org, orgSkel: orgSkel, orgLabel: label}, true
}

// isProtected says whether a canonical host is a protected domain or under
// one.
func (p *Plugin) isProtected(host string) bool {
	if host == "" {
		return false
	}
	_, a, _ := normalize.Domain(host)
	for _, d := range p.protected {
		if host == d.name || strings.HasSuffix(host, "."+d.name) || a == d.ascii || strings.HasSuffix(a, "."+d.ascii) {
			return true
		}
	}
	return false
}

// normName brings a display name to a comparable form: lower case, words
// separated by single spaces, punctuation and quotes dropped, look-alike
// characters folded ("Аlice Lab" with a Cyrillic A equals "alice lab").
func normName(s string) string {
	words := strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !(unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r))
	})
	return normalize.Skeleton(strings.Join(words, " "))
}

// domainTokens returns the dotted words of a display name: candidates for
// a domain or the domain part of an address ("ceo@corp.test", "corp.test").
func domainTokens(s string) []string {
	var out []string
	for _, w := range strings.FieldsFunc(s, func(r rune) bool {
		return !(unicode.IsLetter(r) || unicode.IsDigit(r) || unicode.IsMark(r) || r == '.' || r == '-')
	}) {
		w = strings.Trim(w, ".-")
		if strings.Contains(w, ".") && len(out) < 20 {
			out = append(out, w)
		}
	}
	return out
}

func (p *Plugin) displayNameSpoof(v *view) hit {
	var h hit
	if len(p.names) == 0 && len(p.protected) == 0 {
		return h
	}
	for _, a := range v.of(core.ArtifactEmail) {
		if a.Location != "header.From" {
			continue
		}
		disp := a.Attrs["display_name"]
		dom := emailDomain(a)
		if disp == "" || dom == "" || p.isProtected(dom) {
			continue
		}
		nd := " " + normName(disp) + " "
		for _, n := range p.names {
			if strings.Contains(nd, " "+n+" ") {
				h.add("display name \""+disp+"\" is a protected name, address "+a.Value, a.ID)
				break
			}
		}
		for _, t := range domainTokens(disp) {
			if u, _, ok := normalize.Domain(t); ok && p.isProtected(u) {
				h.add("display name \""+disp+"\" names "+u+", address "+a.Value, a.ID)
				break
			}
		}
	}
	return h
}

// lookalike says how a canonical host imitates a protected domain, or
// returns ok=false. Hosts that are a protected domain or under one never
// match.
func (p *Plugin) lookalike(host string) (target, why string, ok bool) {
	if host == "" || isIP(host) || p.isProtected(host) {
		return "", "", false
	}
	skel := normalize.Skeleton(host)
	org := orgDomain(host)
	orgSkel := normalize.Skeleton(org)
	label, _, _ := strings.Cut(orgSkel, ".")
	for _, d := range p.protected {
		switch {
		case skel == d.skel || orgSkel == d.orgSkel || strings.HasSuffix(skel, "."+d.skel):
			return d.name, "same characters after folding look-alikes", true
		case strings.HasPrefix(skel, d.skel+".") || strings.Contains(skel, "."+d.skel+"."):
			return d.name, "contains the protected domain as labels", true
		case hyphenated(label, d.skel):
			return d.name, "contains the protected domain written with hyphens", true
		case len([]rune(d.orgLabel)) < 4:
			// Short names are a few edits away from too many others.
		case label == d.orgLabel:
			return d.name, "same name under another suffix", true
		default:
			allowed := 1
			if len([]rune(d.orgSkel)) >= 12 {
				allowed = 2
			}
			if dist := editDistance(orgSkel, d.orgSkel, allowed); dist > 0 && dist <= allowed {
				return d.name, "differs by a typo", true
			}
		}
	}
	return "", "", false
}

// hyphenated reports whether label holds the domain with its dots written
// as hyphens, as whole hyphen-separated parts: corp-test-sso for corp.test.
func hyphenated(label, domain string) bool {
	d := strings.ReplaceAll(domain, ".", "-")
	if len(d) < 7 || !strings.Contains(d, "-") {
		return false
	}
	return strings.Contains("-"+label+"-", "-"+d+"-")
}

func (p *Plugin) lookalikeDomain(v *view) hit {
	var h hit
	if len(p.protected) == 0 {
		return h
	}
	seen := map[string]bool{}
	for _, a := range v.of(core.ArtifactDomain) {
		host := domainName(a)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		if target, why, ok := p.lookalike(host); ok {
			h.add(host+" looks like "+target+" ("+why+") in "+a.Location, a.ID)
		}
	}
	return h
}

func (p *Plugin) replyToMismatch(v *view) hit {
	var h hit
	from := map[string]bool{}
	var replyTo []core.Artifact
	for _, a := range v.of(core.ArtifactEmail) {
		switch a.Location {
		case "header.From":
			if d := emailDomain(a); d != "" {
				from[orgDomain(d)] = true
			}
		case "header.Reply-To":
			replyTo = append(replyTo, a)
		}
	}
	if len(from) == 0 {
		return h
	}
	// A mailing list sets Reply-To to the list and sends with its own
	// envelope sender. The List-Id header alone proves nothing, the sender
	// writes it; the envelope domain is what SPF checked, so a Reply-To in
	// that domain sends replies back to whoever really sent the message.
	listDomain := ""
	if v.m.Header().Get("List-Id") != "" {
		if _, d, ok := strings.Cut(strings.Trim(v.m.Envelope.MailFrom, "<> "), "@"); ok {
			listDomain = orgDomain(strings.ToLower(d))
		}
	}
	for _, a := range replyTo {
		d := emailDomain(a)
		// Replies to our own domains reach nobody outside.
		if d == "" || p.isProtected(d) || from[orgDomain(d)] {
			continue
		}
		if listDomain != "" && orgDomain(d) == listDomain {
			continue
		}
		h.add("Reply-To "+a.Value+" is outside the sender's domain", a.ID)
	}
	return h
}

// editDistance is the optimal string alignment distance (Levenshtein with
// adjacent transpositions, so "copr" is one edit from "corp") over runes.
// It gives up early and returns limit+1 once the distance exceeds limit.
func editDistance(a, b string, limit int) int {
	ra, rb := []rune(a), []rune(b)
	if d := len(ra) - len(rb); d > limit || -d > limit {
		return limit + 1
	}
	if len(ra) > 256 || len(rb) > 256 {
		return limit + 1
	}
	prev2 := make([]int, len(rb)+1)
	prev := make([]int, len(rb)+1)
	cur := make([]int, len(rb)+1)
	for j := range prev {
		prev[j] = j
	}
	for i := 1; i <= len(ra); i++ {
		cur[0] = i
		rowMin := cur[0]
		for j := 1; j <= len(rb); j++ {
			cost := 1
			if ra[i-1] == rb[j-1] {
				cost = 0
			}
			cur[j] = min(prev[j]+1, cur[j-1]+1, prev[j-1]+cost)
			if i > 1 && j > 1 && ra[i-1] == rb[j-2] && ra[i-2] == rb[j-1] {
				cur[j] = min(cur[j], prev2[j-2]+1)
			}
			rowMin = min(rowMin, cur[j])
		}
		if rowMin > limit {
			return limit + 1
		}
		prev2, prev, cur = prev, cur, prev2
	}
	return prev[len(rb)]
}
