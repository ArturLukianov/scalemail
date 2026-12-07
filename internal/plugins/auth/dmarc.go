package auth

import (
	"context"
	"errors"
	"fmt"

	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dmarc"

	"scalemail/internal/core"
)

type dmarcOutcome struct {
	domain string // the From domain
	result string // pass, fail, none, permerror
	// policyDomain is where the record was found: the From domain or its
	// organizational domain.
	policyDomain string
	policy       dmarc.Policy // the one that applies: p, or sp for a subdomain
	spfAligned   bool
	dkimAligned  bool
	reason       string
}

// evalDMARC runs DMARC for one From domain (RFC 7489 sections 3.1, 6.6).
// The only error it returns wraps ErrTempFail.
func (p *Plugin) evalDMARC(ctx context.Context, from string, spfOut spfOutcome, dkimOut dkimOutcome) (dmarcOutcome, error) {
	out := dmarcOutcome{domain: from}
	rec, where, err := p.lookupDMARC(ctx, from)
	switch {
	case errors.Is(err, ErrTempFail):
		return out, err
	case errors.Is(err, dmarc.ErrNoPolicy):
		out.result = "none"
		return out, nil
	case err != nil:
		// A broken record is not a policy; RFC 7489 section 6.6.3 says to
		// apply no DMARC processing.
		out.result, out.reason = "permerror", err.Error()
		return out, nil
	}
	out.policyDomain = where
	out.policy = rec.Policy
	if where != from && rec.SubdomainPolicy != "" {
		out.policy = rec.SubdomainPolicy
	}
	// pct is deliberately ignored: a domain that publishes a policy gets it
	// applied to all of its mail.

	out.spfAligned = spfOut.result == spfPass && aligned(spfOut.domain, from, rec.SPFAlignment)
	for _, s := range dkimOut.sigs {
		if s.result == authres.ResultPass && aligned(s.domain, from, rec.DKIMAlignment) {
			out.dkimAligned = true
			break
		}
	}
	if out.spfAligned || out.dkimAligned {
		out.result = "pass"
	} else {
		out.result = "fail"
	}
	return out, nil
}

// lookupDMARC finds the record for the From domain, falling back to the
// organizational domain. It returns where the record was found.
func (p *Plugin) lookupDMARC(ctx context.Context, from string) (*dmarc.Record, string, error) {
	opts := &dmarc.LookupOptions{
		LookupTXT: func(name string) ([]string, error) { return p.dns.LookupTXT(ctx, name) },
	}
	lookup := func(d string) (*dmarc.Record, error) {
		rec, err := dmarc.LookupWithOptions(d, opts)
		if dmarc.IsTempFail(err) {
			return nil, fmt.Errorf("%w: %w", ErrTempFail, err)
		}
		return rec, err
	}
	rec, err := lookup(from)
	if !errors.Is(err, dmarc.ErrNoPolicy) {
		return rec, from, err
	}
	org := orgDomain(from)
	if org == from {
		return nil, from, err
	}
	rec, err = lookup(org)
	return rec, org, err
}

// aligned compares an authenticated domain with the From domain: equal in
// strict mode, same organizational domain in relaxed mode.
func aligned(authDomain, fromDomain string, mode dmarc.AlignmentMode) bool {
	if authDomain == "" {
		return false
	}
	if authDomain == fromDomain {
		return true
	}
	if mode == dmarc.AlignmentStrict {
		return false
	}
	return orgDomain(authDomain) == orgDomain(fromDomain)
}

func (o dmarcOutcome) authres() authres.Result {
	return &authres.DMARCResult{Value: authres.ResultValue(o.result), From: o.domain, Reason: clean(o.reason)}
}

// finding is what a DMARC failure costs, by the policy that applies.
func (o dmarcOutcome) finding() (core.Finding, bool) {
	if o.result != "fail" {
		return core.Finding{}, false
	}
	ev := fmt.Sprintf("From domain %s, policy %s from _dmarc.%s; SPF %s, DKIM %s",
		o.domain, o.policy, o.policyDomain, alignWord(o.spfAligned), alignWord(o.dkimAligned))
	switch o.policy {
	case dmarc.PolicyReject:
		return core.Finding{
			RuleID: RuleDMARCReject, Severity: core.SeverityCritical, Score: scoreDMARCReject,
			Title: "DMARC fails, sender domain asks for rejection", Evidence: ev, Action: core.ActionReject,
		}, true
	case dmarc.PolicyQuarantine:
		return core.Finding{
			RuleID: RuleDMARCQuarantine, Severity: core.SeverityCritical, Score: scoreDMARCQuarantine,
			Title: "DMARC fails, sender domain asks for quarantine", Evidence: ev, Action: core.ActionQuarantine,
		}, true
	default:
		return core.Finding{
			RuleID: RuleDMARCFailNone, Severity: core.SeverityWarning, Score: scoreDMARCFailNone,
			Title: "DMARC fails, sender domain only monitors", Evidence: ev,
		}, true
	}
}

func alignWord(ok bool) string {
	if ok {
		return "aligned"
	}
	return "not aligned"
}

// worstDMARC is the auth.dmarc annotation when From has several domains.
func worstDMARC(outs []dmarcOutcome) string {
	rank := map[string]int{"fail": 4, "permerror": 3, "none": 2, "pass": 1}
	worst := ""
	for _, o := range outs {
		if rank[o.result] > rank[worst] {
			worst = o.result
		}
	}
	return worst
}
