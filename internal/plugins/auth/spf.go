package auth

import (
	"context"
	"net"
	"strings"

	"blitiri.com.ar/go/spf"
	"github.com/emersion/go-msgauth/authres"

	"scalemail/internal/core"
)

const (
	spfNone      = spf.None
	spfFail      = spf.Fail
	spfSoftFail  = spf.SoftFail
	spfPass      = spf.Pass
	spfTempError = spf.TempError
)

type spfOutcome struct {
	result spf.Result
	// domain is the identity checked: the envelope sender's domain, or the
	// HELO name for bounces. DMARC aligns the From domain against it.
	domain   string
	mailFrom string // as given, empty for a bounce
	helo     string
	err      error
}

// checkSPF evaluates SPF for the MAIL FROM identity, or for the HELO
// identity when the reverse path is null (RFC 7208 section 2.4).
func (p *Plugin) checkSPF(ctx context.Context, env core.Envelope) spfOutcome {
	out := spfOutcome{mailFrom: stripBrackets(env.MailFrom), helo: strings.TrimSuffix(env.Helo, ".")}
	sender := out.mailFrom
	if sender == "" {
		sender = "postmaster@" + out.helo
	}
	d, ok := addrDomain(sender)
	if !ok {
		out.result = spfNone
		return out
	}
	out.domain = d
	ip := parseClientIP(env.ClientIP)
	if ip == nil {
		out.result = spfNone
		return out
	}
	out.result, out.err = spf.CheckHostWithSender(ip, out.helo, sender,
		spf.WithContext(ctx), spf.WithResolver(p.dns))
	return out
}

func (o spfOutcome) authres() authres.Result {
	r := &authres.SPFResult{Value: authres.ResultValue(o.result)}
	if o.mailFrom != "" {
		r.From = clean(o.mailFrom)
	} else {
		r.Helo = clean(o.helo)
	}
	return r
}

func (o spfOutcome) evidence() string {
	s := "spf=" + string(o.result) + " for " + o.domain
	if o.err != nil {
		s += " (" + o.err.Error() + ")"
	}
	return s
}

func stripBrackets(s string) string {
	s = strings.TrimSpace(s)
	return strings.TrimSuffix(strings.TrimPrefix(s, "<"), ">")
}

// parseClientIP accepts the forms milter macros use: "1.2.3.4",
// "[1.2.3.4]", "IPv6:2001:db8::1".
func parseClientIP(s string) net.IP {
	s = strings.TrimSuffix(strings.TrimPrefix(strings.TrimSpace(s), "["), "]")
	if len(s) > 5 && strings.EqualFold(s[:5], "ipv6:") {
		s = s[5:]
	}
	return net.ParseIP(s)
}
