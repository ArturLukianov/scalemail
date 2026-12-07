// Package campaigns groups the mail of a window into campaigns (Cluster)
// and holds the validators for names that come from senders. Everything is
// computed from stored data; no model is involved.
package campaigns

import (
	"regexp"
	"strings"

	"golang.org/x/net/idna"
)

var (
	ruleID = regexp.MustCompile(`^[A-Z0-9][A-Z0-9_.-]{0,63}$`)
	label  = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$`)
)

// ValidRuleID reports whether s looks like a rule ID (upper-case letters,
// digits, dot, dash, underscore).
func ValidRuleID(s string) bool { return ruleID.MatchString(s) }

// ValidDomain returns the domain in lower-case ASCII (punycode) form if s
// is a host name with at least two labels of letters, digits and dashes,
// and false otherwise.
func ValidDomain(s string) (string, bool) {
	a, err := idna.Lookup.ToASCII(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if err != nil || len(a) > 253 {
		return "", false
	}
	a = strings.ToLower(a)
	parts := strings.Split(a, ".")
	if len(parts) < 2 {
		return "", false
	}
	for _, p := range parts {
		if !label.MatchString(p) {
			return "", false
		}
	}
	// A top-level label of digits only would make it an IP address.
	if strings.Trim(parts[len(parts)-1], "0123456789") == "" {
		return "", false
	}
	return a, true
}
