package pagecheck

import (
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"scalemail/internal/core"
)

// The selection rule, in order:
//
//  1. Only http(s) URLs; never one on an own, service, partner or skip
//     domain (see listed); never an unsubscribe link (in List-Unsubscribe,
//     or with unsubscribe in its text or path), the one common link whose
//     GET has an effect.
//  2. Each URL once (fragment ignored), at most max_per_host per host.
//  3. Preferred first: links from QR codes and attachments (they hide from
//     the reader and from text filters), then links whose text asks to sign
//     in, verify or view a document, then links on domains the domain-age
//     plugin found new (its age_days attribute or domain.newest
//     annotation), then the rest in the order of the message.
//  4. At most max_urls.

var (
	unsubscribeRe = regexp.MustCompile(`(?i)unsubscribe|opt[ -]?out|abmelden|d[ée]sinscri|darse de baja|manage (?:your )?(?:e-?mail )?(?:preferences|subscription)|email preferences`)
	actionText    = regexp.MustCompile(`(?i)\b(?:sign[ -]?in|log[ -]?in|verify|verification|validate|confirm|review|view|open|access|download|unlock|restore|reactivate|update (?:your )?(?:account|payment|details)|password|secure message|shared (?:a )?(?:file|document)|document|invoice|captcha)\b`)
	headerURL     = regexp.MustCompile(`<([^>]{1,1000})>`)
)

type target struct {
	url  string
	host string
	ids  []string
	pri  int
	pos  int
}

// youngDays is the age below which the domain-age plugin's result raises
// a link's priority.
const youngDays = 90

// selectOpts are the selection settings; the zero value skips nothing
// beyond rule 1's listed domains.
type selectOpts struct {
	maxURLs, perHost int
	skipUnsubscribe  bool
	skipTokens       bool
}

func selectURLs(m *core.Message, l *listed, maxURLs, perHost int) []target {
	out, _ := selectWith(m, l, selectOpts{maxURLs: maxURLs, perHost: perHost, skipUnsubscribe: true})
	return out
}

// selectWith applies the selection rule; the second result counts the
// links skipped because they looked recipient-specific.
func selectWith(m *core.Message, l *listed, o selectOpts) ([]target, int) {
	maxURLs, perHost := o.maxURLs, o.perHost
	tokenSkips := 0
	unsub := map[string]bool{}
	for _, v := range m.Header()["List-Unsubscribe"] {
		for _, sm := range headerURL.FindAllStringSubmatch(v, 10) {
			if k, _, ok := urlKey(sm[1]); ok {
				unsub[k] = true
			}
		}
	}
	young := map[string]bool{}
	if d := m.Annotations["domain.newest"]; d != "" {
		if r, ok := registrable(d); ok {
			young[r] = true
		}
	}
	for _, a := range m.ArtifactsOf(core.ArtifactDomain) {
		if n, err := strconv.Atoi(a.Attrs["age_days"]); err == nil && n < youngDays {
			if r, ok := registrable(a.Canonical()); ok {
				young[r] = true
			}
		}
	}

	byKey := map[string]*target{}
	var all []*target
	for i, a := range m.Artifacts {
		if a.Type != core.ArtifactURL {
			continue
		}
		raw := a.Normalized
		if raw == "" {
			raw = a.Attrs["effective"]
		}
		if raw == "" {
			raw = a.Value
		}
		key, host, ok := urlKey(raw)
		if !ok || l.has(host) {
			continue
		}
		if o.skipUnsubscribe && (unsub[key] || unsubscribeRe.MatchString(a.Attrs["text"]) || unsubscribeRe.MatchString(pathOf(key))) {
			continue
		}
		if o.skipTokens && recipientToken(key, m.Envelope.RcptTo) {
			tokenSkips++
			continue
		}
		if t := byKey[key]; t != nil {
			if a.ID != "" && len(t.ids) < 20 {
				t.ids = append(t.ids, a.ID)
			}
			t.pri = min(t.pri, priority(a, host, young))
			continue
		}
		t := &target{url: key, host: strings.ToLower(host), pos: i, pri: priority(a, host, young)}
		if a.ID != "" {
			t.ids = []string{a.ID}
		}
		byKey[key] = t
		all = append(all, t)
	}
	sort.SliceStable(all, func(i, j int) bool {
		if all[i].pri != all[j].pri {
			return all[i].pri < all[j].pri
		}
		return all[i].pos < all[j].pos
	})
	var out []target
	hosts := map[string]int{}
	for _, t := range all {
		if len(out) >= maxURLs {
			break
		}
		if hosts[t.host] >= perHost {
			continue
		}
		hosts[t.host]++
		out = append(out, *t)
	}
	return out, tokenSkips
}

func priority(a core.Artifact, host string, young map[string]bool) int {
	switch {
	case strings.HasPrefix(a.Location, "qr:") || strings.HasPrefix(a.Location, "attachment:"):
		return 0
	case actionText.MatchString(a.Attrs["text"]):
		return 1
	}
	if r, ok := registrable(host); ok && young[r] {
		return 2
	}
	return 3
}

// urlKey returns the URL to fetch, without fragment and user part, and its
// host; false for anything that is not a fetchable http(s) URL.
func urlKey(raw string) (string, string, bool) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" || len(raw) > 4096 {
		return "", "", false
	}
	u.Fragment, u.RawFragment, u.User = "", "", nil
	u.Host = strings.ToLower(u.Host)
	return u.String(), u.Hostname(), true
}

func pathOf(key string) string {
	u, err := url.Parse(key)
	if err != nil {
		return ""
	}
	return u.Path + "?" + u.RawQuery
}
