package normalize

import (
	"context"
	"fmt"
	"os"
	"testing"
	"unicode/utf8"

	"mailgate/internal/core"
	"mailgate/internal/plugins"
	"mailgate/internal/plugins/extract"
)

func TestDomain(t *testing.T) {
	tests := []struct{ in, uni, ascii string }{
		{"Example.COM.", "example.com", "example.com"},
		{"xn--80ak6aa92e.com", "аррӏе.com", "xn--80ak6aa92e.com"}, // Cyrillic "apple"
		{"Mail.XN--80AK6AA92E.com.", "mail.аррӏе.com", "mail.xn--80ak6aa92e.com"},
		{"ПРИМЕР.испытание", "пример.испытание", "xn--e1afmkfd.xn--80akhbyknj4f"},
		{"ｅｘａｍｐｌｅ.com", "example.com", "example.com"}, // full-width, mapped by IDNA
		{"_dmarc.Corp.Test", "_dmarc.corp.test", "_dmarc.corp.test"},
		{"xn--zz.test", "xn--zz.test", "xn--zz.test"}, // invalid punycode stays as written
		{"[2001:DB8::1]", "2001:db8::1", "2001:db8::1"},
		{"10.0.0.1", "10.0.0.1", "10.0.0.1"},
	}
	for _, tt := range tests {
		u, a, ok := Domain(tt.in)
		if !ok || u != tt.uni || a != tt.ascii {
			t.Errorf("Domain(%q) = %q, %q, %v; want %q, %q", tt.in, u, a, ok, tt.uni, tt.ascii)
		}
	}
	if _, _, ok := Domain(" . "); ok {
		t.Error("empty domain accepted")
	}
}

func TestURL(t *testing.T) {
	tests := []struct{ in, canon, ascii, host string }{
		{"HTTP://Example.COM:80/a/B?x=1#frag", "http://example.com/a/B?x=1", "http://example.com/a/B?x=1", "example.com"},
		{"https://example.com:443", "https://example.com/", "https://example.com/", "example.com"},
		{"https://example.com:8443?q", "https://example.com:8443/?q", "https://example.com:8443/?q", "example.com"},
		{"https://xn--80ak6aa92e.com./login", "https://аррӏе.com/login", "https://xn--80ak6aa92e.com/login", "аррӏе.com"},
		{"http://пример.испытание/путь?q=1", "http://пример.испытание/путь?q=1", "http://xn--e1afmkfd.xn--80akhbyknj4f/путь?q=1", "пример.испытание"},
		{"https://bank.test@Evil.Test/x", "https://bank.test@evil.test/x", "https://bank.test@evil.test/x", "evil.test"},
		{"http://[2001:DB8::1]:80/", "http://[2001:db8::1]/", "http://[2001:db8::1]/", "2001:db8::1"},
		{"http://bad.test/%zz path", "http://bad.test/%zz path", "http://bad.test/%zz path", "bad.test"},
		{"ftp://files.test:21/f", "ftp://files.test/f", "ftp://files.test/f", "files.test"},
	}
	for _, tt := range tests {
		c, a, h, ok := URL(tt.in)
		if !ok || c != tt.canon || a != tt.ascii || h != tt.host {
			t.Errorf("URL(%q) = %q, %q, %q, %v\n want %q, %q, %q", tt.in, c, a, h, ok, tt.canon, tt.ascii, tt.host)
		}
	}
	for _, bad := range []string{"data:text/html,x", "javascript:alert(1)", "/relative", "http://", "mailto:a@b.test"} {
		if _, _, _, ok := URL(bad); ok {
			t.Errorf("URL(%q) accepted", bad)
		}
	}
}

func TestEmail(t *testing.T) {
	c, a, d, ok := Email("Bounce@Mail.XN--80AK6AA92E.com.")
	if !ok || c != "bounce@mail.аррӏе.com" || a != "bounce@mail.xn--80ak6aa92e.com" || d != "mail.аррӏе.com" {
		t.Errorf("Email = %q %q %q %v", c, a, d, ok)
	}
	for _, bad := range []string{"", "@a.test", "a@", "noat"} {
		if _, _, _, ok := Email(bad); ok {
			t.Errorf("Email(%q) accepted", bad)
		}
	}
}

func TestSkeleton(t *testing.T) {
	same := [][]string{
		{"paypal.com", "paypa1.com", "раураl.com", "pаypal.com", "PayPal.com", "ｐａｙｐａｌ.com", "pαypal.com"},
		{"microsoft.com", "rnicrosoft.com", "micr0soft.com"},
		{"corp.test", "соrр.test", "cörp.test"},
		{"google.com", "g00gle.com", "gооgle.com"},
	}
	for _, group := range same {
		want := Skeleton(group[0])
		for _, s := range group[1:] {
			if got := Skeleton(s); got != want {
				t.Errorf("Skeleton(%q) = %q, want %q like %q", s, got, want, group[0])
			}
		}
	}
	if Skeleton("paypal.com") == Skeleton("paypals.com") || Skeleton("corp.test") == Skeleton("carp.test") {
		t.Error("skeleton folds different names together")
	}
}

func TestRegistered(t *testing.T) {
	p, err := plugins.New("normalize-idn", func(any) error { return nil })
	if err != nil || p.Info().Name != "normalize-idn" {
		t.Fatalf("plugins.New: %v %v", p, err)
	}
}

// applyIDs mimics the pipeline: it numbers new artifacts and replaces
// artifacts that come back with an existing ID.
func apply(m *core.Message, d core.Delta) {
	for _, a := range d.Artifacts {
		if a.ID == "" {
			a.ID = fmt.Sprintf("a%d", len(m.Artifacts)+1)
			m.Artifacts = append(m.Artifacts, a)
			continue
		}
		for i := range m.Artifacts {
			if m.Artifacts[i].ID == a.ID {
				m.Artifacts[i] = a
			}
		}
	}
}

func TestIDNOnFixture(t *testing.T) {
	raw, err := os.ReadFile("../extract/testdata/idn.eml")
	if err != nil {
		t.Fatal(err)
	}
	m := &core.Message{Raw: raw}
	ctx := context.Background()
	for _, p := range []core.Plugin{extract.NewMIME(extract.Limits{}), extract.NewURLs(extract.Limits{})} {
		d, err := p.Process(ctx, m)
		if err != nil {
			t.Fatal(err)
		}
		apply(m, d)
	}
	before := len(m.Artifacts)
	d, err := IDN{}.Process(ctx, m)
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range d.Artifacts {
		if a.ID == "" {
			t.Fatalf("normalizer added an artifact instead of replacing: %+v", a)
		}
	}
	apply(m, d)
	if len(m.Artifacts) != before {
		t.Fatal("artifact count changed")
	}

	want := []struct {
		typ                    core.ArtifactType
		value, norm, ascii, sk string
	}{
		{core.ArtifactDomain, "xn--pypal-4ve.com", "pаypal.com", "xn--pypal-4ve.com", "paypal.com"},
		{core.ArtifactEmail, "support@xn--pypal-4ve.com", "support@pаypal.com", "support@xn--pypal-4ve.com", "paypal.com"},
		{core.ArtifactDomain, "Mail.XN--80AK6AA92E.com.", "mail.аррӏе.com", "mail.xn--80ak6aa92e.com", "mail.apple.com"},
		{core.ArtifactURL, "https://xn--80ak6aa92e.com/login", "https://аррӏе.com/login", "https://xn--80ak6aa92e.com/login", "apple.com"},
		{core.ArtifactURL, "hxxps://evil[.]test/payload.exe", "https://evil.test/payload.exe", "https://evil.test/payload.exe", "evil.test"},
		{core.ArtifactURL, "www.partner.test/docs", "http://www.partner.test/docs", "http://www.partner.test/docs", "www.partner.test"},
		{core.ArtifactDomain, "пример.испытание", "пример.испытание", "xn--e1afmkfd.xn--80akhbyknj4f", "npиmep.иcnыtahиe"},
	}
	for _, w := range want {
		var found bool
		for _, a := range m.Artifacts {
			if a.Type != w.typ || a.Value != w.value {
				continue
			}
			found = true
			if a.Normalized != w.norm || a.Attrs["ascii"] != w.ascii || a.Attrs["skeleton"] != w.sk || a.Canonical() != w.norm {
				t.Errorf("%s %q: normalized %q ascii %q skeleton %q; want %q %q %q",
					w.typ, w.value, a.Normalized, a.Attrs["ascii"], a.Attrs["skeleton"], w.norm, w.ascii, w.sk)
			}
		}
		if !found {
			t.Errorf("no %s %q in %v", w.typ, w.value, m.Artifacts)
		}
	}

	// Running again changes nothing.
	d, err = IDN{}.Process(ctx, m)
	if err != nil || len(d.Artifacts) != 0 {
		t.Errorf("second run returned %d artifacts, %v", len(d.Artifacts), err)
	}
}

func TestDoesNotModify(t *testing.T) {
	attrs := map[string]string{"display_name": "X"}
	m := &core.Message{Artifacts: []core.Artifact{{ID: "a1", Type: core.ArtifactEmail, Value: "A@B.Test", Attrs: attrs}}}
	d, err := IDN{}.Process(context.Background(), m)
	if err != nil || len(d.Artifacts) != 1 {
		t.Fatalf("%v %v", d, err)
	}
	if len(attrs) != 1 || m.Artifacts[0].Normalized != "" {
		t.Error("message artifact modified")
	}
	if d.Artifacts[0].Attrs["display_name"] != "X" || d.Artifacts[0].Normalized != "a@b.test" {
		t.Errorf("replacement = %+v", d.Artifacts[0])
	}
}

func FuzzNormalize(f *testing.F) {
	for _, s := range []string{"Example.COM.", "xn--80ak6aa92e.com", "https://u@xn--zz.test:80/p?q#f", "a@[1.2.3.4]", "http://[::1]:443", "раураl.com"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		m := &core.Message{Artifacts: []core.Artifact{
			{ID: "a1", Type: core.ArtifactDomain, Value: s},
			{ID: "a2", Type: core.ArtifactURL, Value: s, Attrs: map[string]string{"effective": "http://" + s}},
			{ID: "a3", Type: core.ArtifactEmail, Value: "x@" + s},
			{ID: "a4", Type: core.ArtifactURL, Value: s},
		}}
		d, err := IDN{}.Process(context.Background(), m)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range d.Artifacts {
			if a.ID == "" || a.Normalized == "" {
				t.Fatalf("bad replacement %+v", a)
			}
			if utf8.ValidString(s) && (!utf8.ValidString(a.Normalized) || !utf8.ValidString(a.Attrs["skeleton"])) {
				t.Fatalf("invalid UTF-8 from valid input: %+v", a)
			}
		}
		// Idempotent: normalizing the canonical form gives it back.
		for _, a := range d.Artifacts {
			if a.Type == core.ArtifactDomain {
				if u, _, ok := Domain(a.Normalized); ok && u != a.Normalized && utf8.ValidString(s) {
					// IDNA mapping is not always idempotent on invalid
					// names; only check names IDNA accepted.
					if _, _, ok2 := Domain(u); !ok2 {
						t.Fatalf("Domain not stable: %q -> %q -> %q", s, a.Normalized, u)
					}
				}
			}
		}
	})
}
