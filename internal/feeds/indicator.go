// Package feeds downloads public threat-intelligence feeds, keeps them in an
// on-disk cache and answers lookups from memory. Nothing here runs while a
// message is processed except the lookups, which never touch the network.
package feeds

import (
	"encoding/hex"
	"net/netip"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/idna"
)

// Kind is the type of an indicator.
type Kind uint8

const (
	KindURL Kind = iota
	KindDomain
	KindIP
	KindSHA256
	numKinds
)

func (k Kind) String() string {
	return [...]string{"url", "domain", "ip", "sha256"}[k]
}

// ParseKind accepts the names used in configuration files.
func ParseKind(s string) (Kind, bool) {
	switch strings.ToLower(s) {
	case "url":
		return KindURL, true
	case "domain", "host":
		return KindDomain, true
	case "ip":
		return KindIP, true
	case "sha256", "hash":
		return KindSHA256, true
	}
	return 0, false
}

// Indicator is one entry of a feed as its adapter parsed it. Value may be in
// any form the feed uses; the set canonicalizes it.
type Indicator struct {
	Kind      Kind
	Value     string
	Threat    string    // feed's threat type, e.g. malware_download, botnet_cc, phishing
	Malware   string    // malware family or tags, if the feed has them
	FirstSeen time.Time // zero if the feed does not say
}

// Meta is the feed's metadata for one indicator as kept in memory. Many
// indicators share the same Meta, so sets store it once.
type Meta struct {
	Threat  string
	Malware string
	// FirstSeen is a date (days since 1970-01-01, UTC), 0 if unknown. A date
	// rather than a time keeps the number of distinct Meta values small.
	FirstSeen int32
}

func (m Meta) FirstSeenDate() (time.Time, bool) {
	if m.FirstSeen == 0 {
		return time.Time{}, false
	}
	return time.Unix(int64(m.FirstSeen)*86400, 0).UTC(), true
}

const maxIndicatorLen = 2048

// idnaProfile converts host names to their ASCII (punycode) form. Lookup is
// lenient enough for the odd names found in feeds and in phishing mail.
var idnaProfile = idna.New(idna.MapForLookup(), idna.Transitional(false), idna.StrictDomainName(false))

// CanonDomain returns the lower-case ASCII form of a host name without a
// trailing dot, or false if s is not a plausible host name.
func CanonDomain(s string) (string, bool) {
	s = strings.TrimSuffix(strings.TrimSpace(s), ".")
	if s == "" || len(s) > 253 {
		return "", false
	}
	ascii, err := idnaProfile.ToASCII(s)
	if err != nil {
		// Feeds contain names with underscores and other characters IDNA
		// rejects; keep them if they are plain ASCII.
		ascii = s
	}
	ascii = strings.ToLower(strings.TrimSuffix(ascii, "."))
	for i := 0; i < len(ascii); i++ {
		c := ascii[i]
		if c <= ' ' || c >= 0x7f || strings.IndexByte("/\\?#@:[]%,;\"'<>", c) >= 0 {
			return "", false
		}
	}
	if ascii == "" || !strings.Contains(ascii, ".") && !isIP(ascii) {
		return "", false
	}
	return ascii, true
}

// CanonIP returns the canonical text form of an IP address. IPv4-mapped
// IPv6 addresses become IPv4. Brackets and zones are removed.
func CanonIP(s string) (string, bool) {
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "["), "]")
	a, err := netip.ParseAddr(s)
	if err != nil {
		return "", false
	}
	return a.Unmap().WithZone("").String(), true
}

func isIP(s string) bool {
	_, ok := CanonIP(s)
	return ok
}

// CanonSHA256 accepts "sha256:<hex>" or bare hex.
func CanonSHA256(s string) (string, bool) {
	s = strings.TrimSpace(s)
	if len(s) > 7 && strings.EqualFold(s[:7], "sha256:") {
		s = s[7:]
	}
	if len(s) != 64 {
		return "", false
	}
	s = strings.ToLower(s)
	if _, err := hex.DecodeString(s); err != nil {
		return "", false
	}
	return s, true
}

// CanonURL brings a URL into the form used as lookup key: lower-case scheme
// and host, host in ASCII without trailing dot, no default port, no
// fragment, "/" for an empty path. Path and query are kept as written, so the
// match is exact. It also returns the canonical host.
func CanonURL(s string) (canon, host string, ok bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > maxIndicatorLen {
		return "", "", false
	}
	u, err := url.Parse(s)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return "", "", false
	}
	scheme := strings.ToLower(u.Scheme)
	h := u.Hostname()
	port := u.Port()
	if ip, isip := CanonIP(h); isip {
		host = ip
	} else if host, ok = CanonDomain(h); !ok {
		return "", "", false
	}
	if (scheme == "http" && port == "80") || (scheme == "https" && port == "443") {
		port = ""
	}
	hp := host
	if strings.Contains(host, ":") {
		hp = "[" + host + "]"
	}
	if port != "" {
		hp += ":" + port
	}
	u.Scheme = scheme
	u.Host = hp
	u.Fragment, u.RawFragment = "", ""
	if u.Path == "" && u.RawPath == "" {
		u.Path = "/"
	}
	return u.String(), host, true
}

// canon returns the lookup key for a value of kind k.
func canon(k Kind, v string) (string, bool) {
	switch k {
	case KindURL:
		c, _, ok := CanonURL(v)
		return c, ok
	case KindDomain:
		return CanonDomain(v)
	case KindIP:
		return CanonIP(v)
	case KindSHA256:
		return CanonSHA256(v)
	}
	return "", false
}

// detectKind guesses the kind of a bare value in a plain list.
func detectKind(v string) (Kind, bool) {
	switch {
	case strings.Contains(v, "://"):
		return KindURL, true
	case isIP(v):
		return KindIP, true
	}
	if _, ok := CanonSHA256(v); ok {
		return KindSHA256, true
	}
	if _, ok := CanonDomain(v); ok {
		return KindDomain, true
	}
	return 0, false
}
