package llm

import (
	"context"
	"fmt"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"

	"scalemail/internal/core"
)

// fixedBackend answers every request with the same verdict and counts the
// calls.
type fixedBackend struct {
	verdict string
	conf    float64
	calls   atomic.Int32
	last    atomic.Pointer[Request]
}

func (b *fixedBackend) Name() string  { return "fixed" }
func (b *fixedBackend) Model() string { return "fixed/" + b.verdict }
func (b *fixedBackend) Cost(Completion) float64 {
	return 0
}

func (b *fixedBackend) Complete(_ context.Context, r Request) (Completion, error) {
	b.calls.Add(1)
	b.last.Store(&r)
	return Completion{Content: fmt.Sprintf(`{"verdict":%q,"confidence":%v,"reasons":[]}`, b.verdict, b.conf)}, nil
}

func accountOrg() *core.OrgContext {
	return &core.OrgContext{
		Domains:        []string{"corp.test"},
		Partners:       []core.OrgPartner{{Name: "Partner Test", Domains: []string{"partner.test"}}},
		Services:       []core.OrgService{{Name: "Partner Cloud", Domains: []string{"app.partner.test"}}, {Name: "Corp Login", Domains: []string{"login.corp.test"}}},
		TrustedDomains: []string{"lumenid.test"},
	}
}

func TestLinkRelations(t *testing.T) {
	o := accountOrg()
	cases := []struct {
		host, sender string
		want         []string
	}{
		{"app.partner.test", "partner.test", []string{"sender", "service", "partner"}},
		{"billing.partner.test", "partner.test", []string{"sender", "partner"}},
		{"login.corp.test", "partner.test", []string{"own", "service"}},
		{"id.lumenid.test", "partner.test", []string{"trusted"}},
		{"partnercloud-support.evil.test", "evil.test", []string{"sender"}},
		{"partnercloud-support.evil.test", "partner.test", []string{"none"}},
		{"evilpartner.test", "", []string{"none"}},
	}
	for _, c := range cases {
		if got := linkRelation(c.host, orgDomain(c.sender), o); !reflect.DeepEqual(got, c.want) {
			t.Errorf("linkRelation(%s, sender %s) = %v, want %v", c.host, c.sender, got, c.want)
		}
	}
	if got := listedAs("partner.test", o); !reflect.DeepEqual(got, []string{"partner"}) {
		t.Errorf("listedAs partner.test = %v", got)
	}
	if got := listedAs("lumenid.test", nil); got != nil {
		t.Errorf("no context: %v", got)
	}
}

// The input tells the model which links are on the sender's domain and
// whether the message was an internal, authenticated submission.
func TestInputSenderAndRelations(t *testing.T) {
	m := mail{
		from:    "Partner Cloud <no-reply@partner.test>",
		subject: "Reset your Partner Cloud password",
		html:    []string{"Someone asked to reset your password."},
		links:   [][2]string{{"https://app.partner.test/reset?t=1", "Reset password"}, {"https://id.lumenid.test/help", "Help"}, {"https://elsewhere.evil.test/x", "x"}},
	}.message("m1")
	m.Org = accountOrg()
	mi, _ := buildInput(m, DefaultConfig().Input)
	if mi.Sender.Domain != "partner.test" || !reflect.DeepEqual(mi.Sender.Listed, []string{"partner"}) {
		t.Errorf("sender %+v", mi.Sender)
	}
	want := [][]string{{"sender", "service", "partner"}, {"trusted"}, {"none"}}
	for i, l := range mi.Links {
		if !reflect.DeepEqual(l.Relation, want[i]) {
			t.Errorf("link %s relation %v, want %v", l.Domain, l.Relation, want[i])
		}
	}

	m.Envelope.AuthUser = "bob@corp.test"
	m.Direction = core.Outbound
	if mi, _ := buildInput(m, DefaultConfig().Input); !mi.Sender.AuthenticatedSubmission || mi.Sender.Direction != "outbound" {
		t.Errorf("submission not reported: %+v", mi.Sender)
	}

	in := DefaultConfig().Input
	in.MaxLinks = 1
	if mi, _ := buildInput(m, in); !mi.LinksOmitted || len(mi.Links) != 1 {
		t.Errorf("links_omitted not set: %+v", mi.Links)
	}

	pr, err := buildPrompt(mi, "", []byte("k"))
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{`"relation"`, `"authenticated_submission"`, `"listed"`} {
		if !strings.Contains(pr.User, s) {
			t.Errorf("prompt data lacks %s", s)
		}
	}
	for _, s := range []string{"ClickFix", "Callback phishing", "Device-code", "bank or payment details", "no proof of legitimacy", "trusted_domains"} {
		if !strings.Contains(pr.System, s) {
			t.Errorf("system prompt lacks %q", s)
		}
	}
	for _, r := range []rune{'\u2013', '\u2014'} {
		if strings.ContainsRune(pr.System, r) {
			t.Errorf("system prompt contains %q", r)
		}
	}
}

func TestTrustedSenderNotAsked(t *testing.T) {
	b := &fixedBackend{verdict: VerdictPhishing, conf: 1}
	p := newTestPlugin(t, testConfig(), b)
	m := mail{from: "no-reply@lumenid.test", subject: "Your code", plain: []string{"code 123456"},
		annotations: map[string]string{"trust.sender": "true"}}.message("m1")
	d, err := p.Process(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	if b.calls.Load() != 0 || len(d.Findings) != 0 || d.Annotations["llm.skipped"] == "" {
		t.Errorf("trusted sender: calls %d, delta %+v", b.calls.Load(), d)
	}
}

// consistentMail is a genuine-looking vendor reset that only the topic gate
// brings to the model: DMARC pass, listed sender, link on its own domain.
func consistentMail(edit func(*mail)) *core.Message {
	ml := mail{
		from:        "Partner Cloud <no-reply@partner.test>",
		subject:     "Reset your Partner Cloud password",
		html:        []string{"Someone asked to reset your password."},
		links:       [][2]string{{"https://app.partner.test/account/reset?token=8f2c", "Reset password"}},
		annotations: map[string]string{"auth.dmarc": "pass", "auth.spf": "pass", "topic.account": "reset"},
	}
	if edit != nil {
		edit(&ml)
	}
	m := ml.message("m1")
	m.Org = accountOrg()
	return m
}

func TestConsistentAccountMailCapped(t *testing.T) {
	cases := []struct {
		name    string
		m       *core.Message
		verdict string
		want    int // what the plugin adds at confidence 1
	}{
		{"phishing on consistent mail is capped", consistentMail(nil), VerdictPhishing, 3},
		{"suspicious on consistent mail adds nothing", consistentMail(nil), VerdictSuspicious, 0},
		{"fraud on consistent mail is capped", consistentMail(nil), VerdictFraud, 3},
		{"link to another domain", consistentMail(func(m *mail) {
			m.links = append(m.links, [2]string{"https://partnercloud-support.evil.test/r", "Reset password"})
		}), VerdictPhishing, 8},
		{"DMARC not passed", consistentMail(func(m *mail) { m.annotations["auth.dmarc"] = "none" }), VerdictPhishing, 8},
		{"unlisted sender that passes DMARC and links to itself", consistentMail(func(m *mail) {
			m.from = "Partner Cloud <no-reply@partnercloud-support.evil.test>"
			m.links = [][2]string{{"https://partnercloud-support.evil.test/account/reset", "Reset password"}}
		}), VerdictPhishing, 8},
		{"bank-detail change is never capped", consistentMail(func(m *mail) { m.annotations["topic.account"] = "bank-change" }), VerdictFraud, 8},
		{"card or payment-method notice is capped like other account mail", consistentMail(func(m *mail) { m.annotations["topic.account"] = "payment" }), VerdictPhishing, 3},
		{"no account topic (wide gate) is capped the same way", consistentMail(func(m *mail) { delete(m.annotations, "topic.account") }), VerdictPhishing, 3},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			b := &fixedBackend{verdict: c.verdict, conf: 1}
			p := newTestPlugin(t, testConfig(), b)
			d, err := p.Process(context.Background(), c.m)
			if err != nil {
				t.Fatal(err)
			}
			if got := gatewayScore(d, 10); got != c.want {
				t.Errorf("adds %d, want %d (%+v)", got, c.want, d.Findings)
			}
			if d.Annotations["llm.verdict"] != c.verdict {
				t.Errorf("verdict annotation %q", d.Annotations["llm.verdict"])
			}
		})
	}

	// Mail that scored 3 or more statically came through the score gate:
	// the verdict counts in full.
	m := consistentMail(nil)
	m.Score = 3
	p := newTestPlugin(t, testConfig(), &fixedBackend{verdict: VerdictPhishing, conf: 1})
	if d, _ := p.Process(context.Background(), m); gatewayScore(d, 10) != 8 {
		t.Errorf("score-gated mail capped: %+v", d.Findings)
	}

	// An authenticated internal submission counts as authenticated.
	m = consistentMail(func(ml *mail) {
		ml.from = "Corp Identity <noreply@corp.test>"
		ml.links = [][2]string{{"https://id.corp.test/reset", "Reset your password"}}
		ml.annotations = map[string]string{"topic.account": "reset"}
	})
	m.Envelope.AuthUser = "bob@corp.test"
	if d, _ := p.Process(context.Background(), m); gatewayScore(d, 10) != 3 {
		t.Errorf("internal submission not treated as consistent: %+v", d.Findings)
	}
}

func TestProfileHasTrustedDomains(t *testing.T) {
	s, _ := buildProfile(accountOrg(), 1500)
	if !strings.Contains(s, `"trusted_domains"`) || !strings.Contains(s, "lumenid.test") {
		t.Errorf("profile %s", s)
	}
}
