package orgctx

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"strings"
	"testing"
	"time"

	"scalemail/internal/core"
)

func sample() core.OrgContext {
	return core.OrgContext{
		Name:           "  Corp   Test‮ ",
		Domains:        []string{"Corp.TEST.", "corp.test", " ", "münchen.test"},
		People:         []core.OrgPerson{{Name: "Alice Lab", Address: "Alice@Corp.Test", Role: "CEO"}, {}},
		Partners:       []core.OrgPartner{{Name: "Partner", Domains: []string{"partner.test"}}},
		Services:       []core.OrgService{{Name: "Login", Domains: []string{"login.corp.test"}, Note: "SSO\nportal"}},
		Procedures:     []core.OrgProcedure{{Topic: "Password reset", Text: "Line one.\r\n\r\n\r\n\x07Line two.  "}},
		Notes:          "​notes",
		TrustedDomains: []string{"Payroll.TEST.", "payroll.test", "", "hr.example"},
	}
}

func TestNormalize(t *testing.T) {
	got, err := Normalize(sample())
	if err != nil {
		t.Fatal(err)
	}
	if got.Name != "Corp Test" {
		t.Errorf("name %q", got.Name)
	}
	if strings.Join(got.Domains, ",") != "corp.test,münchen.test" {
		t.Errorf("domains %q", got.Domains)
	}
	if len(got.People) != 1 || got.People[0].Address != "Alice@corp.test" {
		t.Errorf("people %+v", got.People)
	}
	if got.Services[0].Note != "SSO portal" {
		t.Errorf("single-line note %q", got.Services[0].Note)
	}
	if got.Procedures[0].Text != "Line one.\n\nLine two." {
		t.Errorf("procedure text %q", got.Procedures[0].Text)
	}
	if got.Notes != "notes" || got.Revision == "" {
		t.Errorf("notes %q revision %q", got.Notes, got.Revision)
	}
	if strings.Join(got.TrustedDomains, ",") != "payroll.test,hr.example" {
		t.Errorf("trusted domains %q", got.TrustedDomains)
	}
	again, err := Normalize(got)
	if err != nil || again.Revision != got.Revision {
		t.Errorf("not idempotent: %v %q %q", err, again.Revision, got.Revision)
	}
	empty, err := Normalize(core.OrgContext{})
	if err != nil || empty.Domains == nil || empty.People == nil || empty.TrustedDomains == nil || !empty.IsEmpty() {
		t.Errorf("empty: %+v %v", empty, err)
	}
}

func TestNormalizeRejects(t *testing.T) {
	long := strings.Repeat("x", 2001)
	cases := []struct {
		name  string
		edit  func(*core.OrgContext)
		field string
	}{
		{"IP domain", func(o *core.OrgContext) { o.Domains = []string{"192.0.2.1"} }, "domains[0]"},
		{"single label", func(o *core.OrgContext) { o.Domains = []string{"localhost"} }, "domains[0]"},
		{"URL as domain", func(o *core.OrgContext) { o.Domains = []string{"https://corp.test/"} }, "domains[0]"},
		{"underscore", func(o *core.OrgContext) { o.Domains = []string{"a_b.test"} }, "domains[0]"},
		{"bad address", func(o *core.OrgContext) { o.People = []core.OrgPerson{{Name: "A", Address: "Alice <a@corp.test>"}} }, "people[0].address"},
		{"person without name", func(o *core.OrgContext) { o.People = []core.OrgPerson{{Role: "CEO"}} }, "people[0].name"},
		{"partner without domain", func(o *core.OrgContext) { o.Partners = []core.OrgPartner{{Name: "P"}} }, "partners[0].domains"},
		{"service bad domain", func(o *core.OrgContext) { o.Services = []core.OrgService{{Name: "S", Domains: []string{"x..test"}}} }, "services[0].domains[0]"},
		{"procedure without text", func(o *core.OrgContext) { o.Procedures = []core.OrgProcedure{{Topic: "T"}} }, "procedures[0].text"},
		{"trusted IP", func(o *core.OrgContext) { o.TrustedDomains = []string{"192.0.2.1"} }, "trusted_domains[0]"},
		{"trusted public suffix", func(o *core.OrgContext) { o.TrustedDomains = []string{"co.uk"} }, "trusted_domains[0]"},
		{"trusted URL", func(o *core.OrgContext) { o.TrustedDomains = []string{"https://payroll.test/"} }, "trusted_domains[0]"},
		{"too many trusted", func(o *core.OrgContext) {
			o.TrustedDomains = nil
			for i := range 51 {
				o.TrustedDomains = append(o.TrustedDomains, fmt.Sprintf("t%d.test", i))
			}
		}, "trusted_domains"},
		{"long notes", func(o *core.OrgContext) { o.Notes = long }, "notes"},
		{"too many procedures", func(o *core.OrgContext) {
			for range 21 {
				o.Procedures = append(o.Procedures, core.OrgProcedure{Topic: "t", Text: "x"})
			}
		}, "procedures"},
		{"too big in all", func(o *core.OrgContext) {
			for range 10 {
				o.Procedures = append(o.Procedures, core.OrgProcedure{Topic: "t", Text: long[:1900]})
			}
		}, "context"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			o := sample()
			c.edit(&o)
			_, err := Normalize(o)
			ve, ok := IsValidation(err)
			if !ok {
				t.Fatalf("accepted: %v", err)
			}
			if ve.Problems[0].Field != c.field {
				t.Errorf("problems %+v, want field %s", ve.Problems, c.field)
			}
		})
	}
}

type memStore struct {
	data    []byte
	at      time.Time
	ok      bool
	history []string
}

func (m *memStore) LoadOrgContext(context.Context) ([]byte, time.Time, bool, error) {
	return m.data, m.at, m.ok, nil
}

func (m *memStore) SaveOrgContext(_ context.Context, data []byte, summary string) (time.Time, error) {
	m.data, m.at, m.ok = data, time.Now(), true
	m.history = append(m.history, summary)
	return m.at, nil
}

func (m *memStore) ResetOrgContext(_ context.Context, summary string) (time.Time, error) {
	m.ok = false
	m.history = append(m.history, summary)
	return time.Now(), nil
}

func TestService(t *testing.T) {
	ctx := context.Background()
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	cfg, _ := Normalize(core.OrgContext{Domains: []string{"corp.test"}})
	st := &memStore{}
	s, err := NewService(ctx, cfg, []string{"corp.test"}, st, log)
	if err != nil {
		t.Fatal(err)
	}
	if s.State().Source != SourceConfig || s.Current().Revision != cfg.Revision {
		t.Fatalf("start: %+v", s.State())
	}
	before := s.Current()

	if _, err := s.Update(ctx, core.OrgContext{Domains: []string{"not a domain"}}); err == nil {
		t.Fatal("invalid value accepted")
	}
	got, err := s.Update(ctx, core.OrgContext{Name: "Corp", Partners: []core.OrgPartner{{Name: "P", Domains: []string{"partner.test"}}}})
	if err != nil {
		t.Fatal(err)
	}
	if got.Source != SourceEdited || got.Context.Domains[0] != "corp.test" || s.Current() == before {
		t.Errorf("update: %+v", got)
	}
	if before.Name != "" {
		t.Error("the earlier snapshot changed")
	}
	if !strings.Contains(st.history[0], "partners 0 -> 1") || strings.Contains(st.history[0], "Corp") {
		t.Errorf("summary %q", st.history[0])
	}

	// A restart picks the stored value up.
	s2, err := NewService(ctx, cfg, nil, st, log)
	if err != nil || s2.State().Source != SourceEdited || s2.Current().Revision != got.Context.Revision {
		t.Fatalf("reload: %v %+v", err, s2.State())
	}
	if _, err := s2.Reset(ctx); err != nil || s2.State().Source != SourceConfig || s2.Current() != s2.State().Config {
		t.Errorf("reset: %v %+v", err, s2.State())
	}

	// A stored value that no longer validates falls back to the file.
	bad, _ := json.Marshal(core.OrgContext{Domains: []string{"192.0.2.1"}})
	s3, err := NewService(ctx, cfg, nil, &memStore{data: bad, ok: true}, log)
	if err != nil || s3.State().Source != SourceConfig {
		t.Errorf("invalid stored value: %v %+v", err, s3.State())
	}
}

func TestCovers(t *testing.T) {
	list := []string{"payroll.test", "münchen.test"}
	cases := []struct {
		host string
		want string
		ok   bool
	}{
		{"payroll.test", "payroll.test", true},
		{"mail.Payroll.TEST.", "payroll.test", true},
		{"xn--mnchen-3ya.test", "münchen.test", true},
		{"a.xn--mnchen-3ya.test", "münchen.test", true},
		{"evilpayroll.test", "", false}, // not a subdomain
		{"payroll.test.evil.test", "", false},
		{"test", "", false},
		{"", "", false},
	}
	for _, c := range cases {
		got, ok := Covers(c.host, list)
		if got != c.want || ok != c.ok {
			t.Errorf("Covers(%q) = %q %v, want %q %v", c.host, got, ok, c.want, c.ok)
		}
	}
	if _, ok := TrustedDomain(nil, "payroll.test"); ok {
		t.Error("nil context trusts")
	}
	if d, ok := TrustedDomain(&core.OrgContext{TrustedDomains: list}, "x.payroll.test"); !ok || d != "payroll.test" {
		t.Errorf("TrustedDomain: %q %v", d, ok)
	}
}

func TestDiffTrusted(t *testing.T) {
	a := &core.OrgContext{TrustedDomains: []string{"a.test"}}
	b := &core.OrgContext{TrustedDomains: []string{"b.test"}}
	if got := Diff(a, b); got != "trusted domains +b.test -a.test" {
		t.Errorf("Diff = %q", got)
	}
}
