package milter

import (
	"strings"
	"testing"

	"github.com/d--j/go-milter"
)

func TestAuthservID(t *testing.T) {
	tests := map[string]string{
		"mail.corp.test; dmarc=pass":             "mail.corp.test",
		" MAIL.Corp.Test ; spf=pass":             "mail.corp.test",
		"mail.corp.test 1; none":                 "mail.corp.test",
		"(forged) mail.corp.test (x); dkim=pass": "mail.corp.test",
		"\r\n\tmail.corp.test;\r\n\tspf=fail":    "mail.corp.test",
		"; spf=pass":                             "",
	}
	for in, want := range tests {
		if got := authservID(in); got != want {
			t.Errorf("authservID(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestFold(t *testing.T) {
	long := "mail.corp.test; spf=pass smtp.mailfrom=carol@partner.test; dkim=pass header.d=partner.test header.s=lab; dmarc=pass header.from=partner.test"
	got := fold("Authentication-Results", long)
	if strings.ReplaceAll(got, "\n ", " ") != long {
		t.Errorf("folding changed more than line breaks: %q", got)
	}
	for i, line := range strings.Split(got, "\n") {
		if n := len(line); (i == 0 && n+len("Authentication-Results: ") > foldWidth) || n > foldWidth {
			t.Errorf("line %d too long (%d): %q", i, n, line)
		}
	}
	if fold("X", "short") != "short" {
		t.Error("short value folded")
	}

	sig := "v=1; a=rsa-sha256; c=simple/simple; d=corp.test; s=lab; h=from:to:subject:date; bh=" +
		strings.Repeat("H", 44) + "; b=" + strings.Repeat("Q", 344)
	got = fold("DKIM-Signature", sig)
	before, b, _ := strings.Cut(got, "; b=")
	if before+"; b=" != sig[:strings.Index(sig, "; b=")+4] {
		t.Errorf("DKIM-Signature changed outside b=: %q", before)
	}
	if strings.Join(strings.Fields(b), "") != strings.Repeat("Q", 344) || !strings.Contains(b, "\n\t") {
		t.Errorf("b= not folded correctly: %q", b)
	}
}

func TestForgedAuthResultsRemoved(t *testing.T) {
	h := start(t, nil)
	o := h.send(t, mail{
		headers: basic(
			[2]string{"Authentication-Results", "MX.corp.test; dmarc=pass"},
			[2]string{"Authentication-Results", "other.test; spf=pass"},
			[2]string{"Authentication-Results", "mx.corp.test (lies); dkim=pass"},
		),
		body: "hi\r\n",
	})
	if o.act.Type != milter.ActionAccept {
		t.Fatalf("action %s", o.act)
	}
	var ops []string
	for _, m := range headerOps(o.mods)["Authentication-Results"] {
		switch {
		case m.Type == milter.ActionChangeHeader && m.HeaderValue == "":
			ops = append(ops, "del "+string(rune('0'+m.HeaderIndex)))
		case m.Type == milter.ActionInsertHeader:
			ops = append(ops, "ins "+strings.TrimSpace(m.HeaderValue))
		default:
			ops = append(ops, m.String())
		}
	}
	want := "del 3,del 1,ins mx.corp.test; none"
	if got := strings.Join(ops, ","); got != want {
		t.Errorf("ops %q, want %q", got, want)
	}
}
