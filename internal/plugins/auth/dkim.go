package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
)

type dkimSig struct {
	domain string // d=, normalized
	result authres.ResultValue
	reason string
}

type dkimOutcome struct {
	sigs    []dkimSig
	skipped bool  // more signatures than max_signatures
	broken  error // the header could not be read at all
	temp    error // a key lookup failed temporarily
}

// checkDKIM verifies up to maxSignatures signatures. Only an error from ctx
// is returned; everything else is a result.
func (p *Plugin) checkDKIM(ctx context.Context, raw []byte) (dkimOutcome, error) {
	var out dkimOutcome
	verifs, err := dkim.VerifyWithOptions(bytes.NewReader(raw), &dkim.VerifyOptions{
		LookupTXT:        func(name string) ([]string, error) { return p.dns.LookupTXT(ctx, name) },
		MaxVerifications: p.maxSignatures,
	})
	if cerr := ctx.Err(); cerr != nil {
		return out, cerr
	}
	switch {
	case errors.Is(err, dkim.ErrTooManySignatures):
		out.skipped = true
	case err != nil:
		out.broken = err
		return out, nil
	}
	for _, v := range verifs {
		s := dkimSig{result: authres.ResultPass}
		if d, ok := normDomain(v.Domain); ok {
			s.domain = d
		} else {
			s.domain = clean(v.Domain)
		}
		switch {
		case v.Err == nil:
		case dkim.IsTempFail(v.Err):
			s.result, s.reason = authres.ResultTempError, v.Err.Error()
			if out.temp == nil {
				out.temp = v.Err
			}
		case dkim.IsPermFail(v.Err):
			s.result, s.reason = authres.ResultPermError, v.Err.Error()
		default:
			s.result, s.reason = authres.ResultFail, v.Err.Error()
		}
		out.sigs = append(out.sigs, s)
	}
	return out, nil
}

func (o dkimOutcome) passCount() int {
	n := 0
	for _, s := range o.sigs {
		if s.result == authres.ResultPass {
			n++
		}
	}
	return n
}

// summary is the auth.dkim annotation: the best result over all signatures.
func (o dkimOutcome) summary() string {
	if o.broken != nil {
		return string(authres.ResultPermError)
	}
	if len(o.sigs) == 0 {
		return string(authres.ResultNone)
	}
	best := authres.ResultValue("")
	rank := map[authres.ResultValue]int{authres.ResultPass: 4, authres.ResultTempError: 3, authres.ResultFail: 2, authres.ResultPermError: 1}
	for _, s := range o.sigs {
		if rank[s.result] > rank[best] {
			best = s.result
		}
	}
	return string(best)
}

func (o dkimOutcome) authres() []authres.Result {
	if o.broken != nil {
		return []authres.Result{&authres.DKIMResult{Value: authres.ResultPermError, Reason: "header unreadable"}}
	}
	if len(o.sigs) == 0 {
		return []authres.Result{&authres.DKIMResult{Value: authres.ResultNone}}
	}
	out := make([]authres.Result, 0, len(o.sigs))
	for _, s := range o.sigs {
		out = append(out, &authres.DKIMResult{Value: s.result, Domain: s.domain, Reason: clean(s.reason)})
	}
	return out
}

func (o dkimOutcome) evidence() string {
	parts := make([]string, 0, len(o.sigs))
	for _, s := range o.sigs {
		parts = append(parts, fmt.Sprintf("d=%s %s (%s)", s.domain, s.result, s.reason))
	}
	if o.skipped {
		parts = append(parts, "further signatures not checked")
	}
	return strings.Join(parts, "; ")
}
