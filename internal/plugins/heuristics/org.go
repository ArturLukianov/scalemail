package heuristics

import (
	"slices"
	"sync/atomic"

	"scalemail/internal/core"
	"scalemail/internal/orgctx"
)

// The company context (core.OrgContext) adds to the settings: its domains
// are protected domains, its people's names protected names, and its
// partner and service domains are targets for look-alike detection. Being
// one of those domains never lowers a score or exempts a message; it only
// decides what counts as an imitation.

// related is a partner or service domain.
type related struct {
	kind  string // "partner" or "service"
	owner string // the partner's or service's name
}

// orgDerived is what the rules need from one context revision.
type orgDerived struct {
	rev       string
	protected []protectedDomain
	names     []string
	// relatedMatch is a plugin whose protected domains are the partner and
	// service domains, so that look-alikes of them are found by exactly the
	// same tests as look-alikes of our own domains.
	relatedMatch *Plugin
	related      map[string]related // by domain name
	trusted      []string
}

// orgCache keeps the derived lookups of the last context seen, so that
// they are rebuilt when the context changes, not for every message.
type orgCache struct {
	cur atomic.Pointer[orgDerived]
}

// withOrg returns the plugin as the rules should see it for a message with
// context o: p itself without a context, otherwise a copy whose protected
// domains and names include the context's.
func (p *Plugin) withOrg(o *core.OrgContext) *Plugin {
	if o.IsEmpty() || p.org == nil {
		return p
	}
	rev := o.Revision
	if rev == "" {
		rev = orgctx.Revision(o) // a context that did not come through the gateway
	}
	d := p.org.cur.Load()
	if d == nil || d.rev != rev {
		d = p.derive(o, rev)
		p.org.cur.Store(d)
	}
	cp := *p
	cp.protected, cp.names = d.protected, d.names
	cp.relatedMatch, cp.related = d.relatedMatch, d.related
	cp.trusted = d.trusted
	return &cp
}

func (p *Plugin) derive(o *core.OrgContext, rev string) *orgDerived {
	d := &orgDerived{
		rev:       rev,
		protected: slices.Clone(p.protected),
		names:     slices.Clone(p.names),
		related:   map[string]related{},
	}
	for _, dom := range o.Domains {
		if pd, ok := newProtectedDomain(dom); ok && !slices.ContainsFunc(d.protected, func(x protectedDomain) bool { return x.name == pd.name }) {
			d.protected = append(d.protected, pd)
		}
	}
	for _, person := range o.People {
		if n := normName(person.Name); n != "" && !slices.Contains(d.names, n) {
			d.names = append(d.names, n)
		}
	}
	match := &Plugin{}
	add := func(kind, owner, dom string) {
		pd, ok := newProtectedDomain(dom)
		if !ok {
			return
		}
		// A service under our own domain (login.corp.test) is covered by
		// the protected domains already.
		for _, own := range d.protected {
			if own.org == pd.org {
				return
			}
		}
		if _, dup := d.related[pd.name]; dup {
			return
		}
		d.related[pd.name] = related{kind: kind, owner: owner}
		match.protected = append(match.protected, pd)
	}
	for _, s := range o.Services {
		for _, dom := range s.Domains {
			add("service", s.Name, dom)
		}
	}
	for _, pt := range o.Partners {
		for _, dom := range pt.Domains {
			add("partner", pt.Name, dom)
		}
	}
	// Trusted domains are worth imitating for the same reason: their mail
	// is believed. Their look-alikes are flagged like a partner's.
	for _, dom := range o.TrustedDomains {
		add("trusted", "", dom)
	}
	d.trusted = slices.Clone(o.TrustedDomains)
	if len(match.protected) > 0 {
		d.relatedMatch = match
	}
	return d
}

// lookalikePartner finds sender and link domains that imitate a partner or
// service domain. A host in the same organisational domain as a listed one
// is that organisation's own (another tenant of a shared service), not an
// imitation; our own domains are left to HEUR-LOOKALIKE-DOMAIN.
func (p *Plugin) lookalikePartner(v *view) hit {
	var h hit
	if p.relatedMatch == nil {
		return h
	}
	seen := map[string]bool{}
	for _, a := range v.of(core.ArtifactDomain) {
		host := domainName(a)
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		if p.isProtected(host) {
			continue
		}
		if _, _, own := p.lookalike(host); own {
			continue // reported as a look-alike of our own domain
		}
		org := orgDomain(host)
		if slices.ContainsFunc(p.relatedMatch.protected, func(d protectedDomain) bool { return d.org == org }) {
			continue
		}
		if target, why, ok := p.relatedMatch.lookalike(host); ok {
			r := p.related[target]
			whose := "domain of " + r.kind + " \"" + r.owner + "\""
			if r.kind == "trusted" {
				whose = "a trusted domain"
			}
			h.add(host+" looks like "+target+", "+whose+" ("+why+") in "+a.Location, a.ID)
		}
	}
	return h
}
