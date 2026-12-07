package heuristics

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scalemail/internal/core"
	"scalemail/internal/orgctx"
)

// contextFixtures are shared with the LLM plugin's tests: the company
// context of the fictional corp.test and messages about passwords, real
// and fake.
const contextFixtures = "../llm/testdata/context"

func fixtureOrg(t testing.TB) *core.OrgContext {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(contextFixtures, "org.json"))
	if err != nil {
		t.Fatal(err)
	}
	var o core.OrgContext
	if err := json.Unmarshal(b, &o); err != nil {
		t.Fatal(err)
	}
	n, err := orgctx.Normalize(o)
	if err != nil {
		t.Fatal(err)
	}
	return &n
}

func fixture(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(contextFixtures, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// bare is the plugin with no protected domains or names of its own: all of
// them come from the context.
func bare(t testing.TB) *Plugin {
	t.Helper()
	p, err := New(DefaultSettings())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func withOrg(m *core.Message, o *core.OrgContext) *core.Message {
	m.Org = o
	return m
}

// coveredElsewhere lists rules that TestRules (which runs without a
// company context) cannot fire; TestContextRules covers them.
var coveredElsewhere = map[string]bool{"HEUR-LOOKALIKE-PARTNER": true}

func TestContextRules(t *testing.T) {
	org := fixtureOrg(t)
	shared := &core.OrgContext{Domains: []string{"corp.test"},
		Services: []core.OrgService{{Name: "Okta", Domains: []string{"corp.okta.test"}}}}
	cases := []struct {
		name     string
		org      *core.OrgContext
		raw      string
		want     []string // rules that must fire; all others must not
		evidence string
	}{
		// The password-reset family: real mail from listed places stays
		// quiet, imitations of them do not.
		{"genuine reset from the listed login service", org, fixture(t, "reset-genuine.eml"), nil, ""},
		{"reset with the link off the list", org, fixture(t, "reset-offlist.eml"), nil, ""}, // left to the LLM
		{"reset from a look-alike of our domain", org, fixture(t, "reset-lookalike.eml"), []string{"HEUR-LOOKALIKE-DOMAIN"}, "looks like corp.test"},
		{"genuine reset from a listed vendor", org, fixture(t, "vendor-reset.eml"), nil, ""},
		{"genuine vendor reset, vendor not in the context", &core.OrgContext{Domains: []string{"corp.test"}}, fixture(t, "vendor-reset.eml"), nil, ""},
		{"genuine vendor reset, no context at all", nil, fixture(t, "vendor-reset.eml"), nil, ""},
		{"reset from a look-alike of a listed vendor", org, fixture(t, "vendor-lookalike.eml"), []string{"HEUR-LOOKALIKE-PARTNER"}, `domain of service "Lumen ID"`},

		{"look-alike of a partner", org, plain(`From: Carol <carol@partnr.test>`, "Invoice attached."), []string{"HEUR-LOOKALIKE-PARTNER"}, `partnr.test looks like partner.test, domain of partner "Partner Test GmbH"`},
		{"the partner itself", org, plain(`From: Carol <carol@partner.test>`, "See https://news.partner.test/x"), nil, ""},
		{"another tenant of a shared service", shared, plain(`From: Okta <noreply@okta.test>`, "Sign in at https://evil.okta.test/"), nil, ""},
		{"a person of the context as display name from outside", org, plain(`From: "Bob Lab" <bob.lab@evil.test>`, "hi"), []string{"HEUR-DISPLAY-NAME-SPOOF"}, "Bob Lab"},
		{"a person of the context from inside", org, plain(`From: "Bob Lab" <bob@corp.test>`, "hi"), nil, ""},
		{"empty context", &core.OrgContext{}, plain(`From: "Bob Lab" <bob.lab@c0rp.test>`, "hi"), nil, ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got, _ := analyze(t, bare(t), withOrg(prepare(t, c.raw), c.org))
			for _, id := range c.want {
				f, ok := got[id]
				if !ok {
					t.Errorf("%s did not fire; findings %v", id, got)
				} else if c.evidence != "" && !strings.Contains(f.Evidence, c.evidence) {
					t.Errorf("%s evidence %q, want it to mention %q", id, f.Evidence, c.evidence)
				}
				delete(got, id)
			}
			if len(got) > 0 {
				t.Errorf("unexpected findings %v", got)
			}
		})
	}
	if r := ruleByID("HEUR-LOOKALIKE-PARTNER"); effective(r.sev, r.score) != effective(ruleByID("HEUR-LOOKALIKE-DOMAIN").sev, 0) {
		t.Error("a look-alike of a partner or service should weigh as much as one of our own domain")
	}
}

// TestContextNeverLowers: with the context added to the lab settings, no
// attack scores less, and mail from a partner gets no free pass.
func TestContextNeverLowers(t *testing.T) {
	org := fixtureOrg(t)
	p := newLab(t)
	files := []string{"attack-ceo-fraud.eml", "attack-credential.eml", "attack-malware.eml"}
	for _, f := range files {
		raw := loadEML(t, f)
		_, without := analyze(t, p, prepare(t, raw))
		_, with := analyze(t, p, withOrg(prepare(t, raw), org))
		if with < without {
			t.Errorf("%s: %d with the context, %d without", f, with, without)
		}
	}
	exe := withAttachment(`From: Carol <carol@partner.test>`, "invoice.pdf.exe", "application/pdf", pePayload)
	_, without := analyze(t, p, prepare(t, exe))
	_, with := analyze(t, p, withOrg(prepare(t, exe), org))
	if with != without || with == 0 {
		t.Errorf("executable from a partner: %d with the context, %d without", with, without)
	}
}

// TestContextCache: derived lookups are rebuilt per revision, not per
// message.
func TestContextCache(t *testing.T) {
	org := fixtureOrg(t)
	p := bare(t)
	m := prepare(t, plain(`From: Carol <carol@partnr.test>`, "hi"))
	analyze(t, p, withOrg(m, org))
	first := p.org.cur.Load()
	analyze(t, p, withOrg(m, org))
	if p.org.cur.Load() != first || first.rev != org.Revision {
		t.Error("rebuilt for the same revision")
	}
	edited := *org
	edited.Partners = nil
	edited.Revision = orgctx.Revision(&edited)
	if got, _ := analyze(t, p, withOrg(m, &edited)); len(got) != 0 {
		t.Errorf("partner removed, still fires: %v", got)
	}
	if p.org.cur.Load() == first {
		t.Error("not rebuilt for a new revision")
	}
}
