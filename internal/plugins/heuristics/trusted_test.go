package heuristics

import (
	"testing"

	"scalemail/internal/core"
	"scalemail/internal/plugins/trust"
)

func trustedOrg(t *testing.T) *core.OrgContext {
	t.Helper()
	o := *fixtureOrg(t)
	o.TrustedDomains = []string{"lumenid.test"}
	o.Revision = "" // derived data is keyed by revision
	return &o
}

func asTrusted(m *core.Message) *core.Message {
	m.Annotations = map[string]string{trust.AnnotationSender: "true", trust.AnnotationReason: "dmarc:lumenid.test"}
	return m
}

// A trusted, authenticated sender: wording rules and the account topic are
// skipped, everything about content and look-alikes still runs.
func TestTrustedSenderSkipsWordingOnly(t *testing.T) {
	p := newLab(t)
	o := trustedOrg(t)
	urgent := plain("From: Lumen ID <no-reply@lumenid.test>\nSubject: Your password expires today",
		"Action required: reset your password immediately or your account will be suspended.")

	plainRun, _ := analyze(t, p, withOrg(prepare(t, urgent), o))
	if _, ok := plainRun["HEUR-URGENCY"]; !ok {
		t.Fatal("urgency does not fire without trust; the test text is wrong")
	}
	if topicOf(t, p, withOrg(prepare(t, urgent), o)) == "" {
		t.Fatal("no account topic without trust")
	}

	got, _ := analyze(t, p, asTrusted(withOrg(prepare(t, urgent), o)))
	if _, ok := got["HEUR-URGENCY"]; ok {
		t.Error("HEUR-URGENCY fired for a trusted sender")
	}
	if topic := topicOf(t, p, asTrusted(withOrg(prepare(t, urgent), o))); topic != "" {
		t.Errorf("account topic %q set for a trusted sender", topic)
	}

	// Dangerous content from a trusted sender (a compromised account).
	page := []byte(`<html><body><script>var b=atob("TUFJTEdBVEU=");var u=URL.createObjectURL(new Blob([b]));var a=document.createElement("a");a.href=u;a.download="x.iso";a.click();</script></body></html>`)
	att := withAttachment("From: Lumen ID <no-reply@lumenid.test>\nSubject: Payslip", "payslip.html", "text/html", page)
	got, total := analyze(t, p, asTrusted(withOrg(prepare(t, att), o)))
	for _, id := range []string{"HEUR-HTML-ATTACHMENT", "HEUR-ATTACHMENT-SCRIPT", "HEUR-HTML-SMUGGLING"} {
		if _, ok := got[id]; !ok {
			t.Errorf("%s did not fire for a trusted sender", id)
		}
	}
	if total < 10 {
		t.Errorf("trusted sender with a smuggling attachment scores %d, want quarantine", total)
	}

	exe := withAttachment("From: Lumen ID <no-reply@lumenid.test>", "tool.exe", "application/octet-stream", []byte("MZ\x90\x00 placeholder"))
	if got, _ := analyze(t, p, asTrusted(withOrg(prepare(t, exe), o))); got["HEUR-ATTACHMENT-EXECUTABLE"].RuleID == "" {
		t.Error("executable attachment not flagged for a trusted sender")
	}

	scheme := htmlMsg("From: Lumen ID <no-reply@lumenid.test>", `<a href="search-ms:query=x&crumb=location:\\198.51.100.7\share">open</a>`)
	if got, _ := analyze(t, p, asTrusted(withOrg(prepare(t, scheme), o))); got["HEUR-URL-DANGEROUS-SCHEME"].RuleID == "" {
		t.Error("dangerous scheme not flagged for a trusted sender")
	}

	look := htmlMsg("From: Lumen ID <no-reply@lumenid.test>", `<a href="https://login.c0rp.test/">sign in</a>`)
	if got, _ := analyze(t, p, asTrusted(withOrg(prepare(t, look), o))); got["HEUR-LOOKALIKE-DOMAIN"].RuleID == "" {
		t.Error("look-alike link not flagged for a trusted sender")
	}
}

// The trust annotation is honoured only as "true"; a trusted domain in
// From without it changes nothing.
func TestTrustedDomainInFromAloneGivesNothing(t *testing.T) {
	p := newLab(t)
	raw := plain("From: Lumen ID <no-reply@lumenid.test>\nSubject: Your password expires today",
		"Action required: reset your password immediately.")
	m := withOrg(prepare(t, raw), trustedOrg(t))
	m.Annotations = map[string]string{trust.AnnotationSender: "yes"}
	if got, _ := analyze(t, p, m); got["HEUR-URGENCY"].RuleID == "" {
		t.Error("urgency skipped without trust.sender=true")
	}
}

func TestTrustedLinks(t *testing.T) {
	p := newLab(t)
	o := trustedOrg(t)
	o.TrustedDomains = append(o.TrustedDomains, "files.top")
	cases := []struct {
		name string
		body string
		rule string
		want bool
	}{
		{"suspicious TLD, trusted", `<a href="https://share.files.top/d/1">file</a>`, "HEUR-URL-SUSPICIOUS-TLD", false},
		{"suspicious TLD, not trusted", `<a href="https://share.other.top/d/1">file</a>`, "HEUR-URL-SUSPICIOUS-TLD", true},
		{"link text shows another host, target trusted", `<a href="https://id.lumenid.test/s">https://portal.corp.test/s</a>`, "HEUR-LINK-TEXT-MISMATCH", false},
		{"link text shows the trusted host, target elsewhere", `<a href="https://id.evil.test/s">https://id.lumenid.test/s</a>`, "HEUR-LINK-TEXT-MISMATCH", true},
		{"redirect to a trusted target", `<a href="https://track.mailer.test/c?url=https%3A%2F%2Fid.lumenid.test%2Fs">go</a>`, "HEUR-URL-REDIRECT", false},
		{"trusted host redirecting elsewhere", `<a href="https://id.lumenid.test/out?url=https%3A%2F%2Fid.evil.test%2Fs">go</a>`, "HEUR-URL-REDIRECT", true},
		{"look-alike of a trusted domain", `<a href="https://lumenid-test.example/s">sign in</a>`, "HEUR-LOOKALIKE-PARTNER", true},
		{"look-alike of a trusted domain, Cyrillic", `<a href="https://lumеnid.test/s">sign in</a>`, "HEUR-LOOKALIKE-PARTNER", true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			m := withOrg(prepare(t, htmlMsg("From: Someone <someone@sender.test>", c.body)), o)
			got, _ := analyze(t, p, m)
			if _, fired := got[c.rule]; fired != c.want {
				t.Errorf("%s fired = %v, want %v (%v)", c.rule, fired, c.want, got[c.rule].Evidence)
			}
		})
	}
}
