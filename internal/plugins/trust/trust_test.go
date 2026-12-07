package trust

import (
	"context"
	"testing"

	"scalemail/internal/core"
)

func org() *core.OrgContext {
	return &core.OrgContext{
		Domains:        []string{"corp.test"},
		Partners:       []core.OrgPartner{{Name: "Partner", Domains: []string{"partner.test"}}},
		TrustedDomains: []string{"lumenid.test"},
	}
}

func TestSender(t *testing.T) {
	cases := []struct {
		name   string
		from   string
		auth   string // AuthUser
		ann    map[string]string
		org    *core.OrgContext
		reason string
	}{
		{"dmarc pass, trusted domain", "no-reply@lumenid.test", "",
			map[string]string{"auth.dmarc": "pass", "auth.from_domain": "lumenid.test"}, org(), "dmarc:lumenid.test"},
		{"dmarc pass, subdomain of a trusted domain", "a@mail.lumenid.test", "",
			map[string]string{"auth.dmarc": "pass", "auth.from_domain": "mail.lumenid.test"}, org(), "dmarc:lumenid.test"},
		{"trusted domain in From, DMARC fails", "no-reply@lumenid.test", "",
			map[string]string{"auth.dmarc": "fail", "auth.from_domain": "lumenid.test"}, org(), ""},
		{"trusted domain, DMARC none (no policy)", "no-reply@lumenid.test", "",
			map[string]string{"auth.dmarc": "none", "auth.from_domain": "lumenid.test"}, org(), ""},
		{"trusted domain, no auth result (auth did not run)", "no-reply@lumenid.test", "", nil, org(), ""},
		{"dmarc pass for a partner: partners are not trusted", "carol@partner.test", "",
			map[string]string{"auth.dmarc": "pass", "auth.from_domain": "partner.test"}, org(), ""},
		{"dmarc pass for a look-alike", "a@lumenid-test.test", "",
			map[string]string{"auth.dmarc": "pass", "auth.from_domain": "lumenid-test.test"}, org(), ""},
		{"suffix trick", "a@evillumenid.test", "",
			map[string]string{"auth.dmarc": "pass", "auth.from_domain": "evillumenid.test"}, org(), ""},
		{"two From domains", "a@lumenid.test, b@evil.test", "",
			map[string]string{"auth.dmarc": "pass", "auth.from_domain": "lumenid.test,evil.test"}, org(), ""},
		{"no context", "no-reply@lumenid.test", "",
			map[string]string{"auth.dmarc": "pass", "auth.from_domain": "lumenid.test"}, nil, ""},
		{"authenticated submission from an own domain", "Bob <bob@corp.test>", "bob@corp.test", nil, org(), "submission"},
		{"authenticated submission with a foreign From", "ceo@evil.test", "bob@corp.test", nil, org(), ""},
		{"KOI8-R display name, dmarc pass, trusted domain", "=?koi8-r?B?8NLJ18XU?= <no-reply@lumenid.test>", "",
			map[string]string{"auth.dmarc": "pass", "auth.from_domain": "lumenid.test"}, org(), "dmarc:lumenid.test"},
		{"windows-1251 display name, authenticated submission", "=?windows-1251?B?z/Do4uXy?= <bob@corp.test>", "bob@corp.test", nil, org(), "submission"},
		{"own domain from outside with DMARC pass is not trusted", "it@corp.test", "",
			map[string]string{"auth.dmarc": "pass", "auth.from_domain": "corp.test"}, org(), ""},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := &core.Message{
				Raw:         []byte("From: " + c.from + "\r\nSubject: x\r\n\r\nbody\r\n"),
				Envelope:    core.Envelope{AuthUser: c.auth},
				Annotations: c.ann,
				Org:         c.org,
			}
			reason, ok := Sender(m)
			if reason != c.reason || ok != (c.reason != "") {
				t.Errorf("Sender = %q %v, want %q", reason, ok, c.reason)
			}
			d, err := Plugin{}.Process(context.Background(), m)
			if err != nil {
				t.Fatal(err)
			}
			if got := d.Annotations[AnnotationSender]; (got == "true") != (c.reason != "") {
				t.Errorf("annotation %q", got)
			}
			if len(d.Findings) != 0 {
				t.Error("trust must not add findings")
			}
		})
	}
}

func TestTrustedLinks(t *testing.T) {
	m := &core.Message{
		Raw: []byte("From: a@evil.test\r\n\r\nx\r\n"),
		Org: org(),
		Artifacts: []core.Artifact{
			{Type: core.ArtifactURL, Value: "https://id.lumenid.test/x", Attrs: map[string]string{"host": "id.lumenid.test"}},
			{Type: core.ArtifactURL, Value: "https://evil.test/", Attrs: map[string]string{"host": "evil.test"}},
		},
	}
	d, _ := Plugin{}.Process(context.Background(), m)
	if d.Annotations[AnnotationLinks] != "1" || d.Annotations[AnnotationSender] != "" {
		t.Errorf("annotations %v", d.Annotations)
	}
}
