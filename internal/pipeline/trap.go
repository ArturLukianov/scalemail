package pipeline

import (
	"strings"

	"scalemail/internal/core"
)

// TrapAnnotation is set to "true" by the engine, before any plugin runs,
// on inbound mail whose recipients are all trap addresses
// (policy.trap_recipients). No plugin may set or change it.
const TrapAnnotation = "trap"

// trapMatcher holds policy.trap_recipients, lower case. Patterns are
// "local@domain" or "@domain"; exclusions start with "!" and win.
type trapMatcher struct {
	addrs, domains, notAddrs, notDomains map[string]bool
}

func newTrapMatcher(patterns []string) *trapMatcher {
	if len(patterns) == 0 {
		return nil
	}
	t := &trapMatcher{addrs: map[string]bool{}, domains: map[string]bool{}, notAddrs: map[string]bool{}, notDomains: map[string]bool{}}
	for _, p := range patterns {
		p = strings.ToLower(strings.TrimSpace(p))
		neg := strings.HasPrefix(p, "!")
		p = strings.TrimPrefix(p, "!")
		switch {
		case strings.HasPrefix(p, "@") && neg:
			t.notDomains[p[1:]] = true
		case strings.HasPrefix(p, "@"):
			t.domains[p[1:]] = true
		case neg:
			t.notAddrs[p] = true
		default:
			t.addrs[p] = true
		}
	}
	return t
}

func (t *trapMatcher) match(rcpt string) bool {
	a := strings.ToLower(strings.TrimSpace(rcpt))
	_, domain, ok := strings.Cut(a, "@")
	if !ok {
		return false
	}
	if t.notAddrs[a] || t.notDomains[domain] {
		return false
	}
	return t.addrs[a] || t.domains[domain]
}

// all reports whether every recipient is a trap; false without recipients.
func (t *trapMatcher) all(rcpts []string) bool {
	if t == nil || len(rcpts) == 0 {
		return false
	}
	for _, r := range rcpts {
		if !t.match(r) {
			return false
		}
	}
	return true
}

// markTrap sets or clears the trap annotation; m.Annotations must be the
// message's own map.
func (e *Engine) markTrap(m *core.Message) {
	if m.Direction == core.Inbound && e.traps.all(m.Envelope.RcptTo) {
		m.Annotations[TrapAnnotation] = "true"
	} else {
		delete(m.Annotations, TrapAnnotation)
	}
}
