package auth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/emersion/go-msgauth/authres"
	"github.com/emersion/go-msgauth/dkim"
	"github.com/emersion/go-msgauth/dmarc"

	"scalemail/internal/core"
)

const (
	ipCorp    = "10.77.0.10"
	ipPartner = "10.77.0.30"
	ipEvil    = "10.77.0.66"
)

// world is the lab's DNS plus a few domains for the policy cases.
type world struct {
	dns  *fakeDNS
	keys map[string]ed25519.PrivateKey // signing domain -> key at selector "lab"
}

func newWorld(t *testing.T) *world {
	t.Helper()
	w := &world{dns: newFakeDNS(), keys: map[string]ed25519.PrivateKey{}}
	d := w.dns
	d.mx["corp.test"] = []string{"mail.corp.test"}
	d.a["mail.corp.test"] = []string{ipCorp}
	d.txt["corp.test"] = []string{"v=spf1 mx -all"}
	d.txt["_dmarc.corp.test"] = []string{"v=DMARC1; p=reject; adkim=s; aspf=s"}

	d.txt["partner.test"] = []string{"v=spf1 ip4:" + ipPartner + " -all"}
	d.txt["mail.partner.test"] = []string{"v=spf1 ip4:" + ipPartner + " -all"}
	d.txt["_dmarc.partner.test"] = []string{"v=DMARC1; p=reject"}

	d.txt["evil.test"] = []string{"v=spf1 ip4:" + ipEvil + " -all"}

	d.txt["quar.test"] = []string{"v=spf1 ip4:10.0.0.5 -all"}
	d.txt["_dmarc.quar.test"] = []string{"v=DMARC1; p=quarantine"}
	d.txt["mon.test"] = []string{"v=spf1 ip4:10.0.0.5 -all"}
	d.txt["_dmarc.mon.test"] = []string{"v=DMARC1; p=none; rua=mailto:r@mon.test"}
	d.txt["org.test"] = []string{"v=spf1 ip4:10.0.0.5 -all"}
	d.txt["_dmarc.org.test"] = []string{"v=DMARC1; p=reject; sp=none"}
	d.txt["_dmarc.pct.test"] = []string{"v=DMARC1; p=reject; pct=0"}
	d.txt["_dmarc.broken.test"] = []string{"v=DMARC1; p=bogus"}
	d.txt["soft.test"] = []string{"v=spf1 ~all"}
	d.txt["tmp.test"] = []string{"v=spf1 ip4:" + ipPartner + " -all"}

	for _, dom := range []string{"corp.test", "mail.corp.test", "partner.test", "evil.test", "tmp.test"} {
		pub, priv, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		w.keys[dom] = priv
		d.txt["lab._domainkey."+dom] = []string{"v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)}
	}
	return w
}

func (w *world) plugin(t *testing.T, s Settings) *Plugin {
	t.Helper()
	if s.AuthservID == "" {
		s.AuthservID = "mail.corp.test"
	}
	p, err := New(s, w.dns)
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// mail builds a message with the given From header fields (none if empty).
func msg(froms ...string) []byte {
	var b strings.Builder
	for _, f := range froms {
		b.WriteString("From: " + f + "\r\n")
	}
	b.WriteString("To: alice@corp.test\r\nSubject: hello\r\nDate: Sun, 06 Dec 2026 10:00:00 +0000\r\n" +
		"Message-ID: <1@test>\r\n\r\nHello Alice,\r\nsee you.\r\n")
	return []byte(b.String())
}

// sign prepends a DKIM-Signature by domain d (selector lab).
func (w *world) sign(t *testing.T, raw []byte, d string) []byte {
	t.Helper()
	var out bytes.Buffer
	err := dkim.Sign(&out, bytes.NewReader(raw), &dkim.SignOptions{
		Domain: d, Selector: "lab", Signer: w.keys[d],
		HeaderCanonicalization: dkim.CanonicalizationRelaxed, BodyCanonicalization: dkim.CanonicalizationRelaxed,
		HeaderKeys: []string{"From", "To", "Subject", "Date", "Message-ID"},
	})
	if err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func inbound(ip, helo, mailFrom string, raw []byte) *core.Message {
	return &core.Message{
		Direction: core.Inbound,
		Envelope:  core.Envelope{ClientIP: ip, Helo: helo, MailFrom: mailFrom, RcptTo: []string{"alice@corp.test"}},
		Raw:       raw,
	}
}

func fired(d core.Delta) map[string]int {
	out := map[string]int{}
	for _, f := range d.Findings {
		out[f.RuleID] = f.EffectiveScore()
	}
	return out
}

func action(d core.Delta) core.Action {
	a := core.ActionNone
	for _, f := range d.Findings {
		a = max(a, f.Action)
	}
	return a
}

func TestProcess(t *testing.T) {
	w := newWorld(t)
	p := w.plugin(t, Settings{})

	tamper := func(raw []byte) []byte { return bytes.Replace(raw, []byte("see you"), []byte("wire money"), 1) }

	tests := []struct {
		name             string
		msg              *core.Message
		spf, dkim, dmarc string
		rules            map[string]int // rule -> effective score
		action           core.Action
	}{
		{
			name: "partner signed, all pass",
			msg:  inbound(ipPartner, "mail.partner.test", "carol@partner.test", w.sign(t, msg("Carol <carol@partner.test>"), "partner.test")),
			spf:  "pass", dkim: "pass", dmarc: "pass",
			rules: map[string]int{},
		},
		{
			name: "spoofed corp.test from attacker, envelope too",
			msg:  inbound(ipEvil, "mail.evil.test", "ceo@corp.test", msg("CEO <ceo@corp.test>")),
			spf:  "fail", dkim: "none", dmarc: "fail",
			rules:  map[string]int{RuleDMARCReject: scoreDMARCReject, RuleSPFFail: scoreSPFFail},
			action: core.ActionReject,
		},
		{
			name: "spoofed partner in header only, own envelope passes SPF",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", msg("carol@partner.test")),
			spf:  "pass", dkim: "none", dmarc: "fail",
			rules:  map[string]int{RuleDMARCReject: scoreDMARCReject},
			action: core.ActionReject,
		},
		{
			name: "attacker's own domain passes SPF and has no DMARC",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", msg("mallory@evil.test")),
			spf:  "pass", dkim: "none", dmarc: "none",
			rules: map[string]int{},
		},
		{
			name: "p=quarantine",
			msg:  inbound(ipEvil, "mail.evil.test", "x@quar.test", msg("x@quar.test")),
			spf:  "fail", dkim: "none", dmarc: "fail",
			rules:  map[string]int{RuleDMARCQuarantine: scoreDMARCQuarantine, RuleSPFFail: scoreSPFFail},
			action: core.ActionQuarantine,
		},
		{
			name: "p=none",
			msg:  inbound(ipEvil, "mail.evil.test", "x@mon.test", msg("x@mon.test")),
			spf:  "fail", dkim: "none", dmarc: "fail",
			rules: map[string]int{RuleDMARCFailNone: scoreDMARCFailNone, RuleSPFFail: scoreSPFFail},
		},
		{
			name: "pct=0 is ignored",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", msg("x@pct.test")),
			spf:  "pass", dkim: "none", dmarc: "fail",
			rules:  map[string]int{RuleDMARCReject: scoreDMARCReject},
			action: core.ActionReject,
		},
		{
			name: "softfail without DMARC",
			msg:  inbound(ipEvil, "mail.evil.test", "x@soft.test", msg("x@soft.test")),
			spf:  "softfail", dkim: "none", dmarc: "none",
			rules: map[string]int{RuleSPFSoftFail: scoreSPFSoftFail},
		},
		{
			name: "domain publishes nothing",
			msg:  inbound(ipEvil, "mail.evil.test", "x@bare.test", msg("x@bare.test")),
			spf:  "none", dkim: "none", dmarc: "none",
			rules: map[string]int{RuleNoAuth: scoreNoAuth},
		},
		{
			name: "broken DKIM signature, From domain without DMARC",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", tamper(w.sign(t, msg("mallory@evil.test"), "evil.test"))),
			spf:  "pass", dkim: "fail", dmarc: "none",
			rules: map[string]int{RuleDKIMInvalid: scoreDKIMInvalid},
		},
		{
			name: "broken DKIM signature of a p=reject domain",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", tamper(w.sign(t, msg("carol@partner.test"), "partner.test"))),
			spf:  "pass", dkim: "fail", dmarc: "fail",
			rules:  map[string]int{RuleDMARCReject: scoreDMARCReject, RuleDKIMInvalid: scoreDKIMInvalid},
			action: core.ActionReject,
		},
		{
			name: "forwarded: SPF fails but aligned DKIM passes, SPF not scored",
			msg:  inbound(ipEvil, "mail.evil.test", "carol@partner.test", w.sign(t, msg("carol@partner.test"), "partner.test")),
			spf:  "fail", dkim: "pass", dmarc: "pass",
			rules: map[string]int{RuleSPFFail: 0},
		},
		{
			name: "valid signature of an unaligned domain does not help",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", w.sign(t, msg("carol@partner.test"), "evil.test")),
			spf:  "pass", dkim: "pass", dmarc: "fail",
			rules:  map[string]int{RuleDMARCReject: scoreDMARCReject},
			action: core.ActionReject,
		},

		// Alignment edge cases.
		{
			name: "relaxed: subdomain From, organizational record, DKIM d=org",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", w.sign(t, msg("news@news.partner.test"), "partner.test")),
			spf:  "pass", dkim: "pass", dmarc: "pass",
			rules: map[string]int{},
		},
		{
			name: "relaxed: SPF on a subdomain of the From domain aligns",
			msg:  inbound(ipPartner, "mail.partner.test", "bounce@mail.partner.test", msg("carol@partner.test")),
			spf:  "pass", dkim: "none", dmarc: "pass",
			rules: map[string]int{},
		},
		{
			name: "strict: DKIM d=subdomain does not align with corp.test",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", w.sign(t, msg("ceo@corp.test"), "mail.corp.test")),
			spf:  "pass", dkim: "pass", dmarc: "fail",
			rules:  map[string]int{RuleDMARCReject: scoreDMARCReject},
			action: core.ActionReject,
		},
		{
			name: "strict: exact DKIM domain aligns",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", w.sign(t, msg("ceo@corp.test"), "corp.test")),
			spf:  "pass", dkim: "pass", dmarc: "pass",
			rules: map[string]int{},
		},
		{
			name: "strict: subdomain From with org DKIM fails, org p=reject applies without sp",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", w.sign(t, msg("it@hr.corp.test"), "corp.test")),
			spf:  "pass", dkim: "pass", dmarc: "fail",
			rules:  map[string]int{RuleDMARCReject: scoreDMARCReject},
			action: core.ActionReject,
		},
		{
			name: "strict: SPF of corp.test itself aligns",
			msg:  inbound(ipCorp, "mail.corp.test", "alice@corp.test", msg("alice@corp.test")),
			spf:  "pass", dkim: "none", dmarc: "pass",
			rules: map[string]int{},
		},
		{
			name: "subdomain policy sp=none overrides p=reject",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", msg("x@sub.org.test")),
			spf:  "pass", dkim: "none", dmarc: "fail",
			rules: map[string]int{RuleDMARCFailNone: scoreDMARCFailNone},
		},
		{
			name: "organizational domain itself gets p, not sp",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", msg("x@org.test")),
			spf:  "pass", dkim: "none", dmarc: "fail",
			rules:  map[string]int{RuleDMARCReject: scoreDMARCReject},
			action: core.ActionReject,
		},
		{
			name: "bounce: HELO identity checked and aligned",
			msg:  inbound(ipPartner, "mail.partner.test", "<>", msg("MAILER-DAEMON@partner.test")),
			spf:  "pass", dkim: "none", dmarc: "pass",
			rules: map[string]int{},
		},
		{
			name: "broken DMARC record is no policy",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", msg("x@broken.test")),
			spf:  "pass", dkim: "none", dmarc: "permerror",
			rules: map[string]int{},
		},

		// From header.
		{
			name: "no From",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", msg()),
			spf:  "pass", dkim: "none", dmarc: "permerror",
			rules: map[string]int{RuleFromMalformed: scoreFromMalformed},
		},
		{
			name: "two From headers, one spoofed",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", msg("mallory@evil.test", "ceo@corp.test")),
			spf:  "pass", dkim: "none", dmarc: "fail",
			rules:  map[string]int{RuleFromMalformed: scoreFromMalformed, RuleDMARCReject: scoreDMARCReject},
			action: core.ActionReject,
		},
		{
			name: "two addresses in one From",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", msg("mallory@evil.test, ceo@corp.test")),
			spf:  "pass", dkim: "none", dmarc: "fail",
			rules:  map[string]int{RuleFromMalformed: scoreFromMalformed, RuleDMARCReject: scoreDMARCReject},
			action: core.ActionReject,
		},
		{
			name: "unparsable From",
			msg:  inbound(ipEvil, "mail.evil.test", "mallory@evil.test", msg("<<<")),
			spf:  "pass", dkim: "none", dmarc: "permerror",
			rules: map[string]int{RuleFromMalformed: scoreFromMalformed},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := p.Process(context.Background(), tt.msg)
			if err != nil {
				t.Fatalf("Process: %v", err)
			}
			got := map[string]string{"spf": d.Annotations["auth.spf"], "dkim": d.Annotations["auth.dkim"], "dmarc": d.Annotations["auth.dmarc"]}
			want := map[string]string{"spf": tt.spf, "dkim": tt.dkim, "dmarc": tt.dmarc}
			if !maps.Equal(got, want) {
				t.Errorf("results %v, want %v", got, want)
			}
			if r := fired(d); !maps.Equal(r, tt.rules) {
				t.Errorf("findings %v, want %v\n%+v", r, tt.rules, d.Findings)
			}
			if a := action(d); a != tt.action {
				t.Errorf("action %v, want %v", a, tt.action)
			}
			ar := d.Annotations["header:Authentication-Results"]
			id, results, err := authres.Parse(ar)
			if err != nil || id != "mail.corp.test" {
				t.Fatalf("Authentication-Results %q: id %q, %v", ar, id, err)
			}
			methods := map[string]bool{}
			for _, r := range results {
				switch r.(type) {
				case *authres.SPFResult:
					methods["spf"] = true
				case *authres.DKIMResult:
					methods["dkim"] = true
				case *authres.DMARCResult:
					methods["dmarc"] = true
				}
			}
			if len(methods) != 3 {
				t.Errorf("Authentication-Results %q lacks a method", ar)
			}
			if !strings.Contains(ar, "spf="+tt.spf) || !strings.Contains(ar, "dmarc="+tt.dmarc) {
				t.Errorf("Authentication-Results %q does not match the annotations", ar)
			}
		})
	}
}

func TestFromDomainAnnotation(t *testing.T) {
	w := newWorld(t)
	p := w.plugin(t, Settings{})
	d, err := p.Process(context.Background(), inbound(ipPartner, "mail.partner.test", "carol@partner.test", msg("Carol <Carol@Partner.TEST>")))
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Annotations["auth.from_domain"]; got != "partner.test" {
		t.Errorf("auth.from_domain = %q", got)
	}
}

func TestTemporaryErrors(t *testing.T) {
	tests := []struct {
		name     string
		tempName string
		msg      func(t *testing.T, w *world) *core.Message
	}{
		{"SPF", "tmp.test", func(t *testing.T, w *world) *core.Message {
			return inbound(ipPartner, "mail.partner.test", "x@tmp.test", msg("x@partner.test"))
		}},
		{"DKIM", "lab._domainkey.tmp.test", func(t *testing.T, w *world) *core.Message {
			return inbound(ipPartner, "mail.partner.test", "carol@partner.test", w.sign(t, msg("x@tmp.test"), "tmp.test"))
		}},
		{"DMARC", "_dmarc.tmp.test", func(t *testing.T, w *world) *core.Message {
			return inbound(ipPartner, "mail.partner.test", "carol@partner.test", msg("x@tmp.test"))
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w := newWorld(t)
			w.dns.temp[tt.tempName] = true
			p := w.plugin(t, Settings{})
			d, err := p.Process(context.Background(), tt.msg(t, w))
			if !errors.Is(err, ErrTempFail) {
				t.Fatalf("err = %v, want ErrTempFail", err)
			}
			if r := fired(d); !maps.Equal(r, map[string]int{RuleTempError: 0}) {
				t.Errorf("findings %v, want only %s", r, RuleTempError)
			}
			if d.Findings[0].Severity != core.SeverityInfo {
				t.Errorf("severity %v", d.Findings[0].Severity)
			}
		})
	}
}

func TestOutboundIsSkipped(t *testing.T) {
	w := newWorld(t)
	p := w.plugin(t, Settings{})
	m := inbound(ipEvil, "x", "ceo@corp.test", msg("ceo@corp.test"))
	m.Direction = core.Outbound
	d, err := p.Process(context.Background(), m)
	if err != nil || len(d.Findings) != 0 || len(d.Annotations) != 0 {
		t.Fatalf("outbound: %+v, %v", d, err)
	}
}

func TestSignatureCountIsBounded(t *testing.T) {
	w := newWorld(t)
	p := w.plugin(t, Settings{MaxSignatures: 2})
	raw := msg("mallory@evil.test")
	for range 4 {
		raw = w.sign(t, raw, "evil.test")
	}
	var lookups atomic.Int32
	counting := &countingDNS{fakeDNS: w.dns, n: &lookups, name: "lab._domainkey.evil.test"}
	p.dns = counting
	d, err := p.Process(context.Background(), inbound(ipEvil, "mail.evil.test", "mallory@evil.test", raw))
	if err != nil {
		t.Fatal(err)
	}
	if n := lookups.Load(); n != 2 {
		t.Errorf("%d key lookups, want 2", n)
	}
	if n := strings.Count(d.Annotations["header:Authentication-Results"], "dkim="); n != 2 {
		t.Errorf("%d dkim results, want 2", n)
	}
}

type countingDNS struct {
	*fakeDNS
	n    *atomic.Int32 // the library verifies signatures in parallel
	name string
}

func (c *countingDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if key(name) == c.name {
		c.n.Add(1)
	}
	return c.fakeDNS.LookupTXT(ctx, name)
}

func TestBareLFMessage(t *testing.T) {
	w := newWorld(t)
	p := w.plugin(t, Settings{})
	signed := w.sign(t, msg("carol@partner.test"), "partner.test")
	lf := bytes.ReplaceAll(signed, []byte("\r\n"), []byte("\n"))
	d, err := p.Process(context.Background(), inbound(ipPartner, "mail.partner.test", "carol@partner.test", lf))
	if err != nil {
		t.Fatal(err)
	}
	if d.Annotations["auth.dkim"] != "pass" {
		t.Errorf("auth.dkim = %q for a message stored with LF line ends", d.Annotations["auth.dkim"])
	}
}

func TestHeaderInjectionIsCleaned(t *testing.T) {
	w := newWorld(t)
	p := w.plugin(t, Settings{})
	d, err := p.Process(context.Background(), inbound(ipEvil, "mail.evil.test", "a\r\nX-Evil: 1@bare.test", msg("x@bare.test")))
	if err != nil {
		t.Fatal(err)
	}
	for k, v := range d.Annotations {
		if strings.ContainsAny(v, "\r\n") {
			t.Errorf("annotation %s has a line break: %q", k, v)
		}
	}
}

func TestNew(t *testing.T) {
	if _, err := New(Settings{AuthservID: "a b"}, newFakeDNS()); err == nil {
		t.Error("authserv_id with a space accepted")
	}
	if _, err := New(Settings{MaxSignatures: -1}, newFakeDNS()); err == nil {
		t.Error("negative max_signatures accepted")
	}
	p, err := New(Settings{}, nil)
	if err != nil || p.authservID == "" || p.maxSignatures != defaultMaxSignatures {
		t.Errorf("defaults: %+v, %v", p, err)
	}
	ids := []string{}
	for _, r := range p.Info().Rules {
		ids = append(ids, r.ID)
	}
	for _, id := range []string{RuleDMARCReject, RuleDMARCQuarantine, RuleDMARCFailNone, RuleSPFFail, RuleSPFSoftFail, RuleDKIMInvalid, RuleNoAuth, RuleFromMalformed, RuleTempError} {
		if !slices.Contains(ids, id) {
			t.Errorf("rule %s not declared", id)
		}
	}
}

func TestAligned(t *testing.T) {
	tests := []struct {
		auth, from string
		strict     bool
		want       bool
	}{
		{"corp.test", "corp.test", true, true},
		{"mail.corp.test", "corp.test", true, false},
		{"mail.corp.test", "corp.test", false, true},
		{"corp.test", "hr.corp.test", false, true},
		{"a.corp.test", "b.corp.test", false, true},
		{"evil.test", "corp.test", false, false},
		{"corp.test.evil.test", "corp.test", false, false},
		{"example.co.uk", "other.co.uk", false, false},
		{"mail.example.co.uk", "example.co.uk", false, true},
		{"", "corp.test", false, false},
	}
	for _, tt := range tests {
		mode := "r"
		if tt.strict {
			mode = "s"
		}
		t.Run(fmt.Sprintf("%s-%s-%s", tt.auth, tt.from, mode), func(t *testing.T) {
			if got := aligned(tt.auth, tt.from, dmarc.AlignmentMode(mode)); got != tt.want {
				t.Errorf("aligned = %v, want %v", got, tt.want)
			}
		})
	}
}
