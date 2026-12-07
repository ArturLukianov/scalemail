package llm

import (
	"slices"
	"strings"

	"golang.org/x/net/idna"
	"golang.org/x/net/publicsuffix"

	"scalemail/internal/core"
	"scalemail/internal/mailaddr"
	"scalemail/internal/orgctx"
)

// Relations of a domain to the message and the organisation, as the model
// reads them in "sender.listed" and "links[].relation". They are facts the
// gateway computed, not claims of the sender: the model cannot see whether
// app.partner.test belongs to Partner Cloud, the gateway can.
const (
	relSender  = "sender"  // same organisational domain as the From address
	relOwn     = "own"     // one of the organisation's own domains
	relService = "service" // a listed service's domain
	relPartner = "partner" // a listed partner's domain
	relTrusted = "trusted" // a trusted domain of the company context
	relNone    = "none"
)

// orgDomain is the registrable domain of host by the Public Suffix List
// (names under a suffix the list does not know, such as .test, count the
// last label as the suffix).
func orgDomain(host string) string {
	h := strings.TrimSuffix(strings.ToLower(strings.TrimSpace(host)), ".")
	if h == "" {
		return ""
	}
	a, err := idna.Lookup.ToASCII(h)
	if err != nil {
		a = h
	}
	reg, err := publicsuffix.EffectiveTLDPlusOne(a)
	if err != nil {
		return a
	}
	return reg
}

// listedAs says which lists of the company context cover domain d.
func listedAs(d string, o *core.OrgContext) []string {
	if o == nil || d == "" {
		return nil
	}
	var out []string
	if _, ok := orgctx.Covers(d, o.Domains); ok {
		out = append(out, relOwn)
	}
	for _, s := range o.Services {
		if _, ok := orgctx.Covers(d, s.Domains); ok {
			out = append(out, relService)
			break
		}
	}
	for _, p := range o.Partners {
		if _, ok := orgctx.Covers(d, p.Domains); ok {
			out = append(out, relPartner)
			break
		}
	}
	if _, ok := orgctx.TrustedDomain(o, d); ok {
		out = append(out, relTrusted)
	}
	return out
}

// linkRelation is the relation of a link host to the sender and to the
// organisation; ["none"] when it has none.
func linkRelation(host, senderOrg string, o *core.OrgContext) []string {
	var out []string
	if senderOrg != "" && orgDomain(host) == senderOrg {
		out = append(out, relSender)
	}
	out = append(out, listedAs(host, o)...)
	if len(out) == 0 {
		return []string{relNone}
	}
	return out
}

// fromDomain is the domain of the single From address, lower case, or ""
// for none, several or an unparsable header.
func fromDomain(m *core.Message) string {
	list, err := mailaddr.ParseList(m.Header().Get("From"))
	if err != nil || len(list) != 1 {
		return ""
	}
	at := strings.LastIndexByte(list[0].Address, '@')
	if at < 0 {
		return ""
	}
	return strings.ToLower(strings.TrimSuffix(list[0].Address[at+1:], "."))
}

// consistentAccountMail says whether the message reached the model only
// through a gate that needs no finding (the account topic, or the wide gate
// for mail with a link, QR code or attachment: its score is still below the
// score gate) and is consistent on every fact the gateway can check: the
// sender is authenticated (DMARC pass, or an authenticated submission), its
// domain is listed in the company context (own, service, partner or
// trusted), and every link stays on the sender's organisational domain. A
// change of bank details never counts: such requests come from compromised
// genuine accounts too, which is why payment procedures ask for a
// call-back. A "payment" topic (update your card, payment declined) is
// ordinary account mail and does count.
//
// The listed-sender condition is what keeps this from helping an attacker
// who registers a domain, sets up DMARC and links to it: that domain is not
// in the context.
func consistentAccountMail(m *core.Message, mi modelInput, gateBelow int) bool {
	kinds := m.Annotations["topic.account"]
	if m.Score >= gateBelow {
		return false
	}
	if strings.Contains(kinds, "bank-change") {
		return false
	}
	if mi.Sender == nil || mi.Sender.Domain == "" || len(mi.Sender.Listed) == 0 {
		return false
	}
	if !(m.Annotations["auth.dmarc"] == "pass" || mi.Sender.AuthenticatedSubmission) {
		return false
	}
	if mi.LinksOmitted {
		return false
	}
	for _, l := range mi.Links {
		if !slices.Contains(l.Relation, relSender) {
			return false
		}
	}
	return true
}
