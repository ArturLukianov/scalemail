// Package auth is the built-in plugin "auth": SPF, DKIM and DMARC
// verification of inbound mail. It reports what the sender domain's own
// policy says about the message and adds an Authentication-Results header.
//
// The protocols come from libraries (blitiri.com.ar/go/spf,
// github.com/emersion/go-msgauth); this package only wires them together and
// does the DMARC policy discovery and alignment, which go-msgauth leaves to
// the caller.
package auth

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"

	"github.com/emersion/go-msgauth/authres"

	"scalemail/internal/core"
	"scalemail/internal/plugins"
)

// Resolver is the DNS the plugin uses. *net.Resolver satisfies it; tests
// pass a fake. Temporary failures must be reported as *net.DNSError with
// IsTemporary or IsTimeout set and missing names as *net.DNSError with
// IsNotFound set, because the libraries classify errors that way.
type Resolver interface {
	LookupTXT(ctx context.Context, name string) ([]string, error)
	LookupMX(ctx context.Context, name string) ([]*net.MX, error)
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
	LookupAddr(ctx context.Context, addr string) ([]string, error)
}

// ErrTempFail is wrapped by the error Process returns when a DNS lookup
// failed temporarily, so that on_error: tempfail defers the mail instead of
// judging it on half the evidence.
var ErrTempFail = errors.New("auth: temporary DNS failure")

// Settings is the "settings" block of the plugin's configuration entry.
type Settings struct {
	// AuthservID names us in Authentication-Results. Default: the host name.
	AuthservID string `yaml:"authserv_id"`
	// MaxSignatures bounds how many DKIM signatures of one message are
	// checked; each costs a DNS lookup and a pass over the body. Default 5.
	MaxSignatures int `yaml:"max_signatures"`
}

const (
	defaultMaxSignatures = 5
	// maxFromDomains bounds DMARC evaluations for a From with many addresses.
	maxFromDomains = 5
)

// Rule IDs.
const (
	RuleDMARCReject     = "AUTH-DMARC-REJECT"
	RuleDMARCQuarantine = "AUTH-DMARC-QUARANTINE"
	RuleDMARCFailNone   = "AUTH-DMARC-FAIL-NONE"
	RuleSPFFail         = "AUTH-SPF-FAIL"
	RuleSPFSoftFail     = "AUTH-SPF-SOFTFAIL"
	RuleDKIMInvalid     = "AUTH-DKIM-INVALID"
	RuleNoAuth          = "AUTH-NO-AUTH"
	RuleFromMalformed   = "AUTH-FROM-MALFORMED"
	RuleTempError       = "AUTH-TEMPERROR"
)

// Scores, against the default thresholds tag 5, quarantine 10, reject 20.
// The DMARC findings carry an Action, so with allow_blocking the score does
// not decide; without it a p=reject failure still lands in quarantine and a
// p=quarantine failure is tagged and needs little more to be held.
const (
	scoreDMARCReject     = 10
	scoreDMARCQuarantine = 8
	scoreDMARCFailNone   = 3
	scoreSPFFail         = 3
	scoreSPFSoftFail     = 1
	scoreDKIMInvalid     = 2
	scoreNoAuth          = 2
	scoreFromMalformed   = 8
)

var rules = []core.RuleInfo{
	{ID: RuleDMARCReject, DefaultSeverity: core.SeverityCritical, Description: "DMARC fails and the From domain asks for rejection (p=reject)"},
	{ID: RuleDMARCQuarantine, DefaultSeverity: core.SeverityCritical, Description: "DMARC fails and the From domain asks for quarantine (p=quarantine)"},
	{ID: RuleDMARCFailNone, DefaultSeverity: core.SeverityWarning, Description: "DMARC fails; the From domain only monitors (p=none)"},
	{ID: RuleSPFFail, DefaultSeverity: core.SeverityWarning, Description: "SPF fail: the client is not allowed to send for the envelope sender's domain"},
	{ID: RuleSPFSoftFail, DefaultSeverity: core.SeverityNotice, Description: "SPF softfail: the client is probably not allowed to send for the envelope sender's domain"},
	{ID: RuleDKIMInvalid, DefaultSeverity: core.SeverityNotice, Description: "The message has DKIM signatures and none of them verifies"},
	{ID: RuleNoAuth, DefaultSeverity: core.SeverityNotice, Description: "The sender publishes neither DMARC nor SPF and the message is not DKIM-signed"},
	{ID: RuleFromMalformed, DefaultSeverity: core.SeverityCritical, Description: "The message has no From address or several, which defeats DMARC"},
	{ID: RuleTempError, DefaultSeverity: core.SeverityInfo, Description: "A DNS lookup failed temporarily; the message is deferred"},
}

func init() {
	plugins.Register("auth", func(decode func(any) error) (core.Plugin, error) {
		var s Settings
		if err := decode(&s); err != nil {
			return nil, fmt.Errorf("auth: settings: %w", err)
		}
		return New(s, nil)
	})
}

// Plugin is safe for concurrent use: it holds only configuration.
type Plugin struct {
	authservID    string
	maxSignatures int
	dns           Resolver
}

// New builds the plugin. A nil resolver means the system resolver, which
// reads /etc/resolv.conf.
func New(s Settings, r Resolver) (*Plugin, error) {
	if s.MaxSignatures < 0 {
		return nil, fmt.Errorf("auth: max_signatures must not be negative")
	}
	if s.MaxSignatures == 0 {
		s.MaxSignatures = defaultMaxSignatures
	}
	if s.AuthservID == "" {
		h, err := os.Hostname()
		if err != nil {
			return nil, fmt.Errorf("auth: authserv_id not set and no host name: %w", err)
		}
		s.AuthservID = h
	}
	if strings.ContainsAny(s.AuthservID, " \t\r\n;") {
		return nil, fmt.Errorf("auth: authserv_id %q is not a host name", s.AuthservID)
	}
	if r == nil {
		r = &net.Resolver{PreferGo: true}
	}
	return &Plugin{authservID: s.AuthservID, maxSignatures: s.MaxSignatures, dns: r}, nil
}

func (p *Plugin) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        "auth",
		Version:     "1.0.0",
		Description: "SPF, DKIM and DMARC verification of inbound mail",
		Rules:       rules,
	}
}

// Process checks SPF, DKIM and DMARC. Outbound mail is ours and is not
// checked. On a temporary DNS failure it returns the evidence so far, an
// AUTH-TEMPERROR finding and an error wrapping ErrTempFail.
func (p *Plugin) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	if m.Direction == core.Outbound {
		return core.Delta{}, nil
	}
	r := &report{annotations: map[string]string{}}

	from := parseFrom(m.Header())
	if from.malformed != "" {
		r.add(core.Finding{
			RuleID: RuleFromMalformed, Severity: core.SeverityCritical, Score: scoreFromMalformed,
			Title: "From header is malformed", Evidence: from.malformed,
		})
	}
	if len(from.domains) > 0 {
		r.annotations["auth.from_domain"] = strings.Join(from.domains, ",")
	}

	spfOut := p.checkSPF(ctx, m.Envelope)
	r.annotations["auth.spf"] = string(spfOut.result)
	r.results = append(r.results, spfOut.authres())
	if spfOut.result == spfTempError {
		return r.tempfail(ctx, "SPF", spfOut.err)
	}

	raw := withCRLF(m.Raw)
	dkimOut, err := p.checkDKIM(ctx, raw)
	if err != nil {
		return core.Delta{}, err
	}
	r.annotations["auth.dkim"] = dkimOut.summary()
	r.results = append(r.results, dkimOut.authres()...)
	if dkimOut.temp != nil {
		return r.tempfail(ctx, "DKIM", dkimOut.temp)
	}

	var outcomes []dmarcOutcome
	for _, d := range from.domains {
		o, err := p.evalDMARC(ctx, d, spfOut, dkimOut)
		if err != nil {
			if errors.Is(err, ErrTempFail) {
				r.annotations["auth.dmarc"] = "temperror"
				r.results = append(r.results, &authres.DMARCResult{Value: authres.ResultTempError, From: d})
				return r.tempfail(ctx, "DMARC", err)
			}
			return core.Delta{}, err
		}
		outcomes = append(outcomes, o)
	}
	dmarcResult := worstDMARC(outcomes)
	if len(from.domains) == 0 {
		dmarcResult = "permerror"
		r.results = append(r.results, &authres.DMARCResult{Value: authres.ResultPermError, Reason: "no usable From address"})
	}
	r.annotations["auth.dmarc"] = dmarcResult
	for _, o := range outcomes {
		r.results = append(r.results, o.authres())
		if f, ok := o.finding(); ok {
			r.add(f)
		}
	}

	// DMARC pass means the From domain vouches for the message through the
	// other mechanism; an SPF failure then usually means forwarding, not
	// forgery, and is reported without score.
	vouched := dmarcResult == "pass"
	switch spfOut.result {
	case spfFail:
		r.addUnlessVouched(vouched, core.Finding{
			RuleID: RuleSPFFail, Severity: core.SeverityWarning, Score: scoreSPFFail,
			Title: "SPF fail for the envelope sender", Evidence: spfOut.evidence(),
		})
	case spfSoftFail:
		r.addUnlessVouched(vouched, core.Finding{
			RuleID: RuleSPFSoftFail, Severity: core.SeverityNotice, Score: scoreSPFSoftFail,
			Title: "SPF softfail for the envelope sender", Evidence: spfOut.evidence(),
		})
	}
	if len(dkimOut.sigs) > 0 && dkimOut.passCount() == 0 {
		r.addUnlessVouched(vouched, core.Finding{
			RuleID: RuleDKIMInvalid, Severity: core.SeverityNotice, Score: scoreDKIMInvalid,
			Title: "No DKIM signature verifies", Evidence: dkimOut.evidence(),
		})
	}
	if dmarcResult == "none" && spfOut.result == spfNone && len(dkimOut.sigs) == 0 {
		r.add(core.Finding{
			RuleID: RuleNoAuth, Severity: core.SeverityNotice, Score: scoreNoAuth,
			Title:    "Sender publishes no authentication",
			Evidence: fmt.Sprintf("no DMARC record for %s, no SPF record for %s, no DKIM signature", strings.Join(from.domains, ","), spfOut.domain),
		})
	}
	return r.delta(p.authservID), nil
}

// report collects what Process returns.
type report struct {
	annotations map[string]string
	findings    []core.Finding
	results     []authres.Result
}

func (r *report) add(f core.Finding) {
	f.Title = clean(f.Title)
	f.Evidence = clean(f.Evidence)
	r.findings = append(r.findings, f)
}

func (r *report) addUnlessVouched(vouched bool, f core.Finding) {
	if vouched {
		f.Severity = core.SeverityInfo
		f.Score = 0
		f.Evidence += "; not scored because DMARC passes"
	}
	r.add(f)
}

func (r *report) delta(authservID string) core.Delta {
	// authres leaves a blank before ";" after a result without properties.
	ar := strings.TrimSpace(strings.ReplaceAll(authres.Format(authservID, r.results), " ;", ";"))
	r.annotations["header:Authentication-Results"] = ar
	return core.Delta{Annotations: r.annotations, Findings: r.findings}
}

func (r *report) tempfail(ctx context.Context, what string, cause error) (core.Delta, error) {
	if err := ctx.Err(); err != nil {
		return core.Delta{}, err
	}
	r.add(core.Finding{
		RuleID: RuleTempError, Severity: core.SeverityInfo,
		Title: what + " lookup failed temporarily", Evidence: errText(cause),
	})
	return core.Delta{Annotations: r.annotations, Findings: r.findings},
		fmt.Errorf("%w: %s: %w", ErrTempFail, what, cause)
}

// withCRLF returns raw with every bare LF turned into CRLF. The DKIM
// canonicalization works on CRLF lines, as the message travelled over SMTP;
// a copy is made only when the pipeline stored it with bare LFs.
func withCRLF(raw []byte) []byte {
	bare := false
	for i, c := range raw {
		if c == '\n' && (i == 0 || raw[i-1] != '\r') {
			bare = true
			break
		}
	}
	if !bare {
		return raw
	}
	var b bytes.Buffer
	b.Grow(len(raw) + len(raw)/40)
	for i, c := range raw {
		if c == '\n' && (i == 0 || raw[i-1] != '\r') {
			b.WriteByte('\r')
		}
		b.WriteByte(c)
	}
	return b.Bytes()
}

// clean drops control characters and bounds the length of text that may
// come from the message or from DNS, since it ends up in headers and in the UI.
func clean(s string) string {
	const max = 300
	var b strings.Builder
	for _, c := range s {
		if c < 0x20 || c == 0x7f {
			c = ' '
		}
		if b.Len() >= max {
			b.WriteString("...")
			break
		}
		b.WriteRune(c)
	}
	return b.String()
}

func errText(err error) string {
	if err == nil {
		return ""
	}
	return clean(err.Error())
}
