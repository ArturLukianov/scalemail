package llm

import (
	"bytes"
	"encoding/json"

	"scalemail/internal/core"
)

// orgProfile is the company context as the model reads it. Field names are
// part of the system prompt.
type orgProfile struct {
	Name              string              `json:"name,omitempty"`
	Domains           []string            `json:"domains,omitempty"`
	People            []core.OrgPerson    `json:"people,omitempty"`
	Partners          []core.OrgPartner   `json:"partners,omitempty"`
	Services          []core.OrgService   `json:"services,omitempty"`
	Procedures        []core.OrgProcedure `json:"procedures,omitempty"`
	Notes             string              `json:"notes,omitempty"`
	TrustedDomains    []string            `json:"trusted_domains,omitempty"`
	ProceduresOmitted int                 `json:"procedures_omitted,omitempty"`
	NotesOmitted      bool                `json:"notes_omitted,omitempty"`
	Truncated         bool                `json:"truncated,omitempty"`
}

// buildProfile encodes the context within about budget tokens. What does
// not fit is left out in this order, and the profile says so: procedures
// from the last one back (operators put the most important first), the
// notes, then entries of the longest list from its end. Returns "" for no
// context, a zero budget, or a context that cannot be made to fit.
func buildProfile(o *core.OrgContext, budget int) (string, orgProfile) {
	if o.IsEmpty() || budget <= 0 {
		return "", orgProfile{}
	}
	p := orgProfile{
		Name: o.Name, Domains: o.Domains, People: o.People, Partners: o.Partners,
		Services: o.Services, Procedures: o.Procedures, Notes: o.Notes, TrustedDomains: o.TrustedDomains,
	}
	for {
		s := encodeProfile(p)
		if approxTokens(s) <= budget {
			return s, p
		}
		switch {
		case len(p.Procedures) > 0:
			p.Procedures = p.Procedures[:len(p.Procedures)-1]
			p.ProceduresOmitted++
		case p.Notes != "":
			p.Notes, p.NotesOmitted = "", true
		case len(p.TrustedDomains) > 0:
			// Links carry their own "trusted" relation; the list is
			// only a reminder and goes before the people and partners.
			p.TrustedDomains, p.Truncated = nil, true
		case len(p.People)+len(p.Partners)+len(p.Services)+len(p.Domains) > 1:
			p.Truncated = true
			switch longest(len(p.People), len(p.Partners), len(p.Services), len(p.Domains)) {
			case 0:
				p.People = p.People[:len(p.People)-1]
			case 1:
				p.Partners = p.Partners[:len(p.Partners)-1]
			case 2:
				p.Services = p.Services[:len(p.Services)-1]
			default:
				p.Domains = p.Domains[:len(p.Domains)-1]
			}
		default:
			return "", orgProfile{}
		}
	}
}

func longest(n ...int) int {
	best := 0
	for i, v := range n {
		if v > n[best] {
			best = i
		}
	}
	return best
}

func encodeProfile(p orgProfile) string {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", " ")
	if err := enc.Encode(p); err != nil {
		return ""
	}
	return buf.String()
}
