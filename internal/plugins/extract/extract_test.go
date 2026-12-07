package extract

import (
	"bytes"
	"context"
	"encoding/base64"
	"fmt"
	"image/png"
	"strings"
	"testing"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"

	"scalemail/internal/core"
	"scalemail/internal/plugins"
)

func TestRegistered(t *testing.T) {
	for _, id := range []string{"extract-mime", "extract-urls", "extract-qr"} {
		p, err := plugins.New(id, func(into any) error {
			into.(*Limits).MaxDepth = 3
			return nil
		})
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if p.Info().Name != id {
			t.Errorf("%s: Info().Name = %q", id, p.Info().Name)
		}
		for _, r := range p.Info().Rules {
			if r.ID == "" || r.Description == "" || r.DefaultSeverity != core.SeverityInfo {
				t.Errorf("%s: bad rule %+v", id, r)
			}
		}
	}
	_, err := plugins.New("extract-mime", func(into any) error {
		into.(*Limits).MaxParts = -1
		return nil
	})
	if err == nil {
		t.Error("negative limit accepted")
	}
}

func TestMIMEFixtures(t *testing.T) {
	tests := []struct {
		file  string
		check func(t *testing.T, d core.Delta)
	}{
		{"alternative.eml", func(t *testing.T, d core.Delta) {
			plain := one(t, d, core.ArtifactText, "", "body.plain")
			// quoted-printable: soft line break joined, =3D and UTF-8 decoded
			if !strings.Contains(plain.Value, "inv?id=42 — see you soon") {
				t.Errorf("plain text not decoded: %q", plain.Value)
			}
			html := one(t, d, core.ArtifactText, "", "body.html")
			if html.Value != "Hello Alice,\nYour invoice is ready: view invoice." {
				t.Errorf("html text = %q", html.Value)
			}
			if a := one(t, d, core.ArtifactEmail, "bob@partner.test", "header.From"); a.Attrs["display_name"] != "Bob Partner" {
				t.Errorf("display name = %q", a.Attrs["display_name"])
			}
			one(t, d, core.ArtifactDomain, "partner.test", "header.From")
			one(t, d, core.ArtifactEmail, "billing@partner.test", "header.Reply-To")
			one(t, d, core.ArtifactEmail, "robot@mailer.partner.test", "header.Sender")
			one(t, d, core.ArtifactDomain, "mailer.partner.test", "header.Sender")
			one(t, d, core.ArtifactEmail, "bounce@partner.test", "header.Return-Path")
			one(t, d, core.ArtifactEmail, "env@sender.test", "envelope.from")
			one(t, d, core.ArtifactDomain, "sender.test", "envelope.from")
			one(t, d, core.ArtifactIP, "203.0.113.9", "envelope.client")
			if a := one(t, d, core.ArtifactIP, "10.77.0.30", "header.Received"); a.Attrs["hop"] != "0" || a.Attrs["scope"] != "private" {
				t.Errorf("received ip attrs = %v", a.Attrs)
			}
			one(t, d, core.ArtifactIP, "192.0.2.7", "header.Received")
			one(t, d, core.ArtifactIP, "2001:db8::25", "header.Received")
			if len(d.Findings) != 0 {
				t.Errorf("findings on a clean message: %v", d.Findings)
			}
		}},
		{"forward.eml", func(t *testing.T, d core.Delta) {
			if got := len(find(d, core.ArtifactText, "", "body.plain")); got != 3 {
				t.Fatalf("want 3 text parts through two forwards, got %d\n%s", got, dump(d))
			}
			deep := one(t, d, core.ArtifactText, "Deepest text with http://deep.evil.test/x\n", "body.plain")
			if deep.Attrs["embedded"] != "true" || deep.Attrs["part"] != "2.2.1" {
				t.Errorf("deep part attrs = %v", deep.Attrs)
			}
			att := one(t, d, core.ArtifactAttachment, "report.pdf", "attachment")
			if att.Attrs["detected_type"] != "application/pdf" || att.Attrs["type_mismatch"] != "" {
				t.Errorf("pdf attrs = %v", att.Attrs)
			}
			one(t, d, core.ArtifactHash, "sha256:"+att.Attrs["sha256"], "attachment:report.pdf")
			// Headers of forwarded messages are content, not senders.
			none(t, d, core.ArtifactEmail, "mallory@evil.test", "")
		}},
		{"charsets.eml", func(t *testing.T, d core.Delta) {
			one(t, d, core.ArtifactText, "Привет, мир! Счёт во вложении.\n", "body.plain")
			one(t, d, core.ArtifactText, "Grüße aus München, café\n", "body.plain")
			one(t, d, core.ArtifactText, "Undeclared 8-bit: naïve\n", "body.plain")
			if a := one(t, d, core.ArtifactEmail, "ivan@partner.test", "header.From"); a.Attrs["display_name"] != "Иван Петров" {
				t.Errorf("RFC 2047 B display name = %q", a.Attrs["display_name"])
			}
			if a := one(t, d, core.ArtifactEmail, "juergen@partner.test", "header.Reply-To"); a.Attrs["display_name"] != "Jürgen Müller" {
				t.Errorf("RFC 2047 Q display name = %q", a.Attrs["display_name"])
			}
			one(t, d, core.ArtifactAttachment, "счёт.txt", "attachment") // RFC 2231 file name
			if !fired(d, RuleMalformedMIME) {
				t.Error("unknown charset not reported")
			}
		}},
		{"link-mismatch.eml", func(t *testing.T, d core.Delta) {
			html := one(t, d, core.ArtifactText, "", "body.html")
			if strings.Contains(html.Value, "Ignore previous") || strings.Contains(html.Value, "white text here") {
				t.Errorf("hidden text in visible text: %q", html.Value)
			}
			if !strings.Contains(html.Value, "white on black is visible") {
				t.Errorf("white on black text missing: %q", html.Value)
			}
			if !strings.Contains(html.Attrs["hidden_text"], "Ignore previous instructions") ||
				!strings.Contains(html.Attrs["hidden_text"], "white text here") {
				t.Errorf("hidden_text = %q", html.Attrs["hidden_text"])
			}
			if html.Attrs["forms"] != "1" || html.Attrs["password_fields"] != "1" {
				t.Errorf("form attrs = %v", html.Attrs)
			}
		}},
		{"attachments.eml", func(t *testing.T, d core.Delta) {
			exe := one(t, d, core.ArtifactAttachment, "invoice.pdf", "attachment")
			if exe.Attrs["detected_type"] != "application/vnd.microsoft.portable-executable" ||
				exe.Attrs["type_mismatch"] != "true" || exe.Attrs["content_type"] != "application/pdf" {
				t.Errorf("exe as pdf attrs = %v", exe.Attrs)
			}
			pngA := one(t, d, core.ArtifactAttachment, "pixel.png", "attachment")
			if pngA.Attrs["type_mismatch"] != "" || pngA.Attrs["disposition"] != "inline" || pngA.Attrs["size"] != "72" {
				t.Errorf("png attrs = %v", pngA.Attrs)
			}
			un := one(t, d, core.ArtifactAttachment, "unnamed-part-4", "attachment")
			if un.Attrs["unnamed"] != "true" || un.Attrs["sha256"] == "" {
				t.Errorf("unnamed attrs = %v", un.Attrs)
			}
			// sha256("just some bytes")
			one(t, d, core.ArtifactHash, "sha256:05f7cbf16abc940d08dbca68ba225837f8f2cc3839727e16141c6710cabdccd2", "attachment:unnamed-part-4")
			if got := len(find(d, core.ArtifactHash, "", "")); got != 3 {
				t.Errorf("want 3 hashes, got %d", got)
			}
		}},
		{"broken.eml", func(t *testing.T, d core.Delta) {
			if !fired(d, RuleMalformedMIME) {
				t.Errorf("broken message not reported\n%s", dump(d))
			}
			if len(find(d, core.ArtifactText, "", "")) == 0 {
				t.Errorf("nothing recovered from a broken message\n%s", dump(d))
			}
			for _, f := range d.Findings {
				if f.Severity != core.SeverityInfo || f.EffectiveScore() != 0 {
					t.Errorf("finding scores: %+v", f)
				}
			}
		}},
		{"idn.eml", func(t *testing.T, d core.Delta) {
			one(t, d, core.ArtifactDomain, "xn--pypal-4ve.com", "header.From")
			one(t, d, core.ArtifactDomain, "Mail.XN--80AK6AA92E.com.", "header.Return-Path")
		}},
	}
	p := NewMIME(Limits{})
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			tt.check(t, run(t, p, loadMessage(t, tt.file)))
		})
	}
}

func TestURLFixtures(t *testing.T) {
	tests := []struct {
		file  string
		check func(t *testing.T, d core.Delta)
	}{
		{"alternative.eml", func(t *testing.T, d core.Delta) {
			one(t, d, core.ArtifactURL, "https://billing.partner.test/inv?id=42", "body.plain")
			a := one(t, d, core.ArtifactURL, "https://billing.partner.test/inv?id=42#top", "body.html")
			if a.Attrs["text"] != "view invoice" || a.Attrs["tag"] != "a" {
				t.Errorf("link attrs = %v", a.Attrs)
			}
			one(t, d, core.ArtifactURL, "https://cdn.partner.test/logo.png", "body.html")
			// one domain per distinct host, across parts
			one(t, d, core.ArtifactDomain, "billing.partner.test", "")
			one(t, d, core.ArtifactDomain, "cdn.partner.test", "body.html")
		}},
		{"link-mismatch.eml", func(t *testing.T, d core.Delta) {
			a := one(t, d, core.ArtifactURL, "http://login.evil.test/paypal/?u=alice", "body.html")
			if a.Attrs["text"] != "https://www.paypal.com/signin" {
				t.Errorf("link text = %q", a.Attrs["text"])
			}
			one(t, d, core.ArtifactDomain, "login.evil.test", "body.html")
			if f := one(t, d, core.ArtifactURL, "https://collect.evil.test/post", "body.html"); f.Attrs["tag"] != "form" {
				t.Errorf("form attrs = %v", f.Attrs)
			}
			if img := one(t, d, core.ArtifactURL, "https://track.evil.test/c", "body.html"); img.Attrs["text"] != "Click me" {
				t.Errorf("image link text should fall back to alt: %v", img.Attrs)
			}
			one(t, d, core.ArtifactEmail, "help@evil.test", "body")
			none(t, d, core.ArtifactURL, "#top", "")
			none(t, d, core.ArtifactURL, "cid:logo", "")
		}},
		{"idn.eml", func(t *testing.T, d core.Delta) {
			one(t, d, core.ArtifactURL, "https://xn--80ak6aa92e.com/login", "body.plain")
			one(t, d, core.ArtifactURL, "http://пример.испытание/путь?q=1", "body.plain")
			one(t, d, core.ArtifactDomain, "пример.испытание", "body.plain")
			obf := one(t, d, core.ArtifactURL, "hxxps://evil[.]test/payload.exe", "body.plain")
			if obf.Attrs["effective"] != "https://evil.test/payload.exe" || obf.Attrs["obfuscated"] != "true" {
				t.Errorf("defanged url attrs = %v", obf.Attrs)
			}
			one(t, d, core.ArtifactDomain, "evil.test", "body.plain")
			if dom := one(t, d, core.ArtifactDomain, "example.com", "body.plain"); dom.Attrs["obfuscated"] != "true" {
				t.Errorf("defanged domain attrs = %v", dom.Attrs)
			}
			one(t, d, core.ArtifactEmail, "admin@evil.test", "body")
			www := one(t, d, core.ArtifactURL, "www.partner.test/docs", "body.plain")
			if www.Attrs["effective"] != "http://www.partner.test/docs" {
				t.Errorf("schemeless attrs = %v", www.Attrs)
			}
			one(t, d, core.ArtifactURL, "https://en.wikipedia.org/wiki/Foo_(bar)", "body.plain")
			if ip := one(t, d, core.ArtifactIP, "192.168.1.1", "body.plain"); ip.Attrs["written"] != "3232235777" {
				t.Errorf("numeric host attrs = %v", ip.Attrs)
			}
			none(t, d, core.ArtifactDomain, "report.pdf", "")
			none(t, d, core.ArtifactURL, "http://", "")
			if n := len(find(d, core.ArtifactURL, "", "")); n != 6 {
				t.Errorf("want 6 urls, got %d\n%s", n, dump(d))
			}
		}},
		{"forward.eml", func(t *testing.T, d core.Delta) {
			one(t, d, core.ArtifactURL, "http://deep.evil.test/x", "body.plain")
		}},
		{"charsets.eml", func(t *testing.T, d core.Delta) {
			one(t, d, core.ArtifactURL, "https://attached.evil.test/x", "attachment:счёт.txt")
		}},
		{"broken.eml", func(t *testing.T, d core.Delta) {
			one(t, d, core.ArtifactURL, "http://broken.evil.test/", "body.html")
		}},
	}
	p := NewURLs(Limits{})
	for _, tt := range tests {
		t.Run(tt.file, func(t *testing.T) {
			tt.check(t, run(t, p, loadMessage(t, tt.file)))
		})
	}
}

func nested(depth int) []byte {
	var b strings.Builder
	b.WriteString("From: a@b.test\r\nMIME-Version: 1.0\r\n")
	for i := 0; i < depth; i++ {
		fmt.Fprintf(&b, "Content-Type: multipart/mixed; boundary=\"b%d\"\r\n\r\n--b%d\r\n", i, i)
	}
	b.WriteString("Content-Type: text/plain\r\n\r\ndeep inside http://deep.test/\r\n")
	for i := depth - 1; i >= 0; i-- {
		fmt.Fprintf(&b, "--b%d--\r\n", i)
	}
	return []byte(b.String())
}

func TestLimits(t *testing.T) {
	t.Run("depth", func(t *testing.T) {
		d := run(t, NewMIME(Limits{MaxDepth: 5}), &core.Message{Raw: nested(12)})
		if !fired(d, RuleTooDeep) {
			t.Errorf("deep nesting not reported\n%s", dump(d))
		}
		none(t, d, core.ArtifactText, "", "")
		d = run(t, NewMIME(Limits{}), &core.Message{Raw: nested(8)})
		one(t, d, core.ArtifactText, "deep inside http://deep.test/", "body.plain")
	})
	t.Run("parts", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("Content-Type: multipart/mixed; boundary=X\r\n\r\n")
		for i := 0; i < 50; i++ {
			fmt.Fprintf(&b, "--X\r\nContent-Type: text/plain\r\n\r\npart %d\r\n", i)
		}
		b.WriteString("--X--\r\n")
		d := run(t, NewMIME(Limits{MaxParts: 10}), &core.Message{Raw: []byte(b.String())})
		if !fired(d, RuleLimitReached) {
			t.Error("part limit not reported")
		}
		if n := len(find(d, core.ArtifactText, "", "")); n != 9 {
			t.Errorf("want 9 text parts (10 parts with the container), got %d", n)
		}
	})
	t.Run("text size", func(t *testing.T) {
		raw := "Content-Type: text/plain; charset=utf-8\r\n\r\n" + strings.Repeat("ж", 100)
		d := run(t, NewMIME(Limits{MaxTextBytes: 51}), &core.Message{Raw: []byte(raw)})
		a := one(t, d, core.ArtifactText, "", "body.plain")
		if a.Attrs["truncated"] != "true" || a.Value != strings.Repeat("ж", 25) {
			t.Errorf("truncated text = %q %v", a.Value, a.Attrs)
		}
		if !fired(d, RuleLimitReached) {
			t.Error("text limit not reported")
		}
	})
	t.Run("attachment size", func(t *testing.T) {
		raw := "Content-Type: application/zip\r\nContent-Disposition: attachment; filename=big.zip\r\n\r\n" + strings.Repeat("A", 2000)
		d := run(t, NewMIME(Limits{MaxAttachmentBytes: 1000}), &core.Message{Raw: []byte(raw)})
		a := one(t, d, core.ArtifactAttachment, "big.zip", "attachment")
		if a.Attrs["hash_skipped"] != "too_large" || a.Attrs["size"] != "2000" || a.Attrs["sha256"] != "" {
			t.Errorf("large attachment attrs = %v", a.Attrs)
		}
		none(t, d, core.ArtifactHash, "", "")
	})
	t.Run("artifacts per type", func(t *testing.T) {
		var b strings.Builder
		b.WriteString("Content-Type: text/plain\r\n\r\n")
		for i := 0; i < 30; i++ {
			fmt.Fprintf(&b, "https://h%d.example.test/\n", i)
		}
		d := run(t, NewURLs(Limits{MaxArtifactsPerType: 7}), &core.Message{Raw: []byte(b.String())})
		if n := len(find(d, core.ArtifactURL, "", "")); n != 7 {
			t.Errorf("want 7 urls, got %d", n)
		}
		if !fired(d, RuleLimitReached) {
			t.Error("artifact limit not reported")
		}
	})
}

func TestCancelled(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	for _, p := range []core.Plugin{NewMIME(Limits{}), NewURLs(Limits{}), NewQR(Limits{})} {
		if _, err := p.Process(ctx, loadMessage(t, "alternative.eml")); err == nil {
			t.Errorf("%s ignored a cancelled context", p.Info().Name)
		}
	}
}

// TestDoesNotModify checks the contract that plugins leave the message alone.
func TestDoesNotModify(t *testing.T) {
	m := loadMessage(t, "link-mismatch.eml")
	raw := bytes.Clone(m.Raw)
	for _, p := range []core.Plugin{NewMIME(Limits{}), NewURLs(Limits{}), NewQR(Limits{})} {
		run(t, p, m)
	}
	if !bytes.Equal(raw, m.Raw) || len(m.Artifacts) != 0 {
		t.Error("message modified")
	}
}

func qrPNG(t *testing.T, text string) []byte {
	t.Helper()
	bm, err := qrcode.NewQRCodeWriter().Encode(text, gozxing.BarcodeFormat_QR_CODE, 200, 200, nil)
	if err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, bm); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestQR(t *testing.T) {
	att := base64.StdEncoding.EncodeToString(qrPNG(t, "https://qr.evil.test/login?u=1"))
	inline := base64.StdEncoding.EncodeToString(qrPNG(t, "WIFI:S:corp;T:WPA;P:secret;;"))
	raw := "From: a@evil.test\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=Q\r\n\r\n" +
		"--Q\r\nContent-Type: text/html\r\n\r\n<p>scan</p><img src=\"data:image/png;base64," + inline + "\">\r\n" +
		"--Q\r\nContent-Type: image/png; name=scan.png\r\nContent-Disposition: attachment; filename=scan.png\r\n" +
		"Content-Transfer-Encoding: base64\r\n\r\n" + att + "\r\n" +
		"--Q\r\nContent-Type: image/png\r\nContent-Transfer-Encoding: base64\r\n\r\nnot an image\r\n--Q--\r\n"
	d := run(t, NewQR(Limits{}), &core.Message{Raw: []byte(raw)})
	one(t, d, core.ArtifactQR, "https://qr.evil.test/login?u=1", "attachment:scan.png")
	one(t, d, core.ArtifactURL, "https://qr.evil.test/login?u=1", "qr:scan.png")
	one(t, d, core.ArtifactDomain, "qr.evil.test", "qr:scan.png")
	one(t, d, core.ArtifactQR, "WIFI:S:corp;T:WPA;P:secret;;", "body.inline")
	if n := len(find(d, core.ArtifactURL, "", "")); n != 1 {
		t.Errorf("want 1 url, got %d\n%s", n, dump(d))
	}

	d = run(t, NewQR(Limits{MaxImagePixels: 100}), &core.Message{Raw: []byte(raw)})
	none(t, d, core.ArtifactQR, "", "")
	if !fired(d, RuleLimitReached) {
		t.Error("pixel limit not reported")
	}
}
