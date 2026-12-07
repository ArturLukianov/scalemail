package auth

import (
	"fmt"
	"net/mail"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"scalemail/internal/mailaddr"
)

type fromInfo struct {
	// domains are the distinct, lower-case, ASCII domains of the From
	// addresses, at most maxFromDomains. DMARC is evaluated for each.
	domains []string
	// malformed says why the From header is unusable for DMARC, or is empty.
	malformed string
}

// parseFrom reads the RFC5322.From identity. DMARC needs exactly one address
// (RFC 7489 section 6.6.1). With several, every domain is still evaluated so
// that "From: ceo@corp.test, x@evil.test" cannot slip past a reject policy.
func parseFrom(h mail.Header) fromInfo {
	var out fromInfo
	fields := h["From"]
	switch {
	case len(fields) == 0:
		out.malformed = "no From header"
		return out
	case len(fields) > 1:
		out.malformed = fmt.Sprintf("%d From headers", len(fields))
	}
	seen := map[string]bool{}
	count := 0
	for _, f := range fields {
		addrs, err := mailaddr.ParseList(f)
		if err != nil {
			if out.malformed == "" {
				out.malformed = "From header does not parse: " + err.Error()
			}
			continue
		}
		for _, a := range addrs {
			count++
			d, ok := addrDomain(a.Address)
			if !ok {
				if out.malformed == "" {
					out.malformed = "From address has no valid domain: " + a.Address
				}
				continue
			}
			if !seen[d] && len(out.domains) < maxFromDomains {
				seen[d] = true
				out.domains = append(out.domains, d)
			}
		}
	}
	if out.malformed == "" {
		switch {
		case count == 0:
			out.malformed = "From header has no address"
		case count > 1:
			out.malformed = fmt.Sprintf("From header has %d addresses", count)
		}
	}
	return out
}

// addrDomain returns the domain of an address in the form DNS uses.
func addrDomain(addr string) (string, bool) {
	at := strings.LastIndexByte(addr, '@')
	if at < 0 {
		return "", false
	}
	return normDomain(addr[at+1:])
}

func normDomain(d string) (string, bool) {
	d = strings.TrimSuffix(strings.TrimSpace(d), ".")
	if d == "" || strings.HasPrefix(d, "[") { // address literals have no DMARC
		return "", false
	}
	a, err := idna.Lookup.ToASCII(d)
	if err != nil || a == "" {
		return "", false
	}
	return strings.ToLower(a), true
}

// orgDomain is the organizational domain of RFC 7489 section 3.2: the
// public suffix plus one label. Names not in the list fall under the
// default rule "*", so the lab's corp.test is its own organizational domain.
func orgDomain(d string) string {
	o, err := publicsuffix.EffectiveTLDPlusOne(d)
	if err != nil {
		return d // d is itself a public suffix
	}
	return o
}
