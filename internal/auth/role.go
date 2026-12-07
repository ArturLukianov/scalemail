package auth

import (
	"errors"
	"regexp"
	"strings"
)

// Role is what a user may do. Each role includes the ones below it.
type Role string

const (
	RoleObserver Role = "observer" // read-only
	RoleOperator Role = "operator" // acts on mail and the company context
	RoleAdmin    Role = "admin"    // everything, including users
)

// Roles lists the roles from the least to the most privileged.
var Roles = []Role{RoleObserver, RoleOperator, RoleAdmin}

// Level orders roles; an unknown role is below every real one.
func (r Role) Level() int {
	switch r {
	case RoleObserver:
		return 1
	case RoleOperator:
		return 2
	case RoleAdmin:
		return 3
	}
	return 0
}

func (r Role) Valid() bool { return r.Level() > 0 }

// AtLeast reports whether r grants everything min grants.
func (r Role) AtLeast(min Role) bool { return r.Valid() && r.Level() >= min.Level() }

var ErrBadName = errors.New("user names have 1 to 64 characters: letters, digits, '.', '_', '-' and '@'")

var namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._@-]{0,63}$`)

// NormalizeName lower-cases a user name and checks its form. Names are
// case-insensitive.
func NormalizeName(name string) (string, error) {
	n := strings.ToLower(strings.TrimSpace(name))
	if !namePattern.MatchString(n) {
		return "", ErrBadName
	}
	return n, nil
}
