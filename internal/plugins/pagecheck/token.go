package pagecheck

import (
	"encoding/base64"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// A link that identifies its recipient is personal: fetching it can confirm
// that the address is read, register a click, or complete an action
// (confirm a subscription, a one-step "verify" link) on the recipient's
// behalf. For a trap address that is exactly what we must not do, and for a
// real mailbox it is a side effect on somebody else's account. The test is
// deliberately broad; a skipped phishing link costs a page check, nothing
// more.

var (
	uuidRe = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	hexRe  = regexp.MustCompile(`(?i)^[0-9a-f]{32,}$`)
	// Characters of base64, base64url, JWT and percent-encoded tokens.
	tokenChars = regexp.MustCompile(`^[A-Za-z0-9_\-=.~%+/]+$`)
)

// minToken is the length from which a mixed-case alphanumeric string is
// taken for a token (a 128-bit value in base64 is 22 characters).
const minToken = 22

// recipientToken reports whether a URL carries the recipient's address
// (plain, percent-decoded or base64) or a long opaque token in a path
// segment or query value.
func recipientToken(raw string, rcpts []string) bool {
	u, err := url.Parse(raw)
	if err != nil {
		return false
	}
	low := strings.ToLower(raw)
	dec, _ := url.QueryUnescape(low)
	for _, r := range rcpts {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "" {
			continue
		}
		local, _, _ := strings.Cut(r, "@")
		if strings.Contains(low, r) || strings.Contains(dec, r) || (len(local) >= 4 && strings.Contains(dec, local)) {
			return true
		}
		for _, enc := range []*base64.Encoding{base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding} {
			if b := enc.EncodeToString([]byte(r)); strings.Contains(raw, strings.TrimRight(b, "=")) {
				return true
			}
		}
	}
	var parts []string
	parts = append(parts, strings.Split(u.EscapedPath(), "/")...)
	for _, vs := range u.Query() {
		parts = append(parts, vs...)
	}
	for _, p := range parts {
		if opaque(p) {
			return true
		}
	}
	return false
}

// opaque: a UUID, a long hex string, or a long string of token characters
// that mixes upper case, lower case and digits (a slug or a word does not).
func opaque(s string) bool {
	if uuidRe.MatchString(s) || hexRe.MatchString(s) {
		return true
	}
	if len(s) < minToken || !tokenChars.MatchString(s) {
		return false
	}
	var upper, lower, digit bool
	for _, c := range s {
		switch {
		case c >= 'A' && c <= 'Z':
			upper = true
		case c >= 'a' && c <= 'z':
			lower = true
		case c >= '0' && c <= '9':
			digit = true
		}
	}
	return upper && lower && digit
}

// rateLimit is a token bucket of page fetches per minute shared by all
// messages, so a flood of spam cannot turn the plugin into a scanner of
// attacker-chosen hosts at the speed of the mail.
type rateLimit struct {
	mu     sync.Mutex
	perMin int
	tokens float64
	last   time.Time
	now    func() time.Time
}

func newRateLimit(perMin int, now func() time.Time) *rateLimit {
	if perMin <= 0 {
		return nil
	}
	return &rateLimit{perMin: perMin, tokens: float64(perMin), last: now(), now: now}
}

// allow takes one token; nil allows everything.
func (r *rateLimit) allow() bool {
	if r == nil {
		return true
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	t := r.now()
	r.tokens = min(float64(r.perMin), r.tokens+t.Sub(r.last).Minutes()*float64(r.perMin))
	r.last = t
	if r.tokens < 1 {
		return false
	}
	r.tokens--
	return true
}
