package heuristics

import (
	"archive/zip"
	"bytes"
	"strings"
	"testing"
)

// ruleCase is a row of TestRules (same fields as its table).
type ruleCase struct {
	rule   string
	name   string
	raw    string
	fire   bool
	strong bool
}

func zipOf(t testing.TB, files ...string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i+1 < len(files); i += 2 {
		w, err := zw.Create(files[i])
		if err != nil {
			t.Fatal(err)
		}
		w.Write([]byte(files[i+1]))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// pdfWith is a small PDF with text lines and link annotations.
func pdfWith(lines []string, links ...string) []byte {
	var b strings.Builder
	b.WriteString("%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n")
	b.WriteString("3 0 obj\n<< /Type /Page /Parent 2 0 R /Contents 4 0 R /Annots [")
	for i := range links {
		b.WriteString(" " + string(rune('5'+i)) + " 0 R")
	}
	b.WriteString("] >>\nendobj\n")
	var c strings.Builder
	c.WriteString("BT /F1 12 Tf 50 780 Td 16 TL\n")
	for _, l := range lines {
		c.WriteString("(" + l + ") Tj T*\n")
	}
	c.WriteString("ET\n")
	b.WriteString("4 0 obj\n<< /Length 0 >>\nstream\n" + c.String() + "endstream\nendobj\n")
	for i, l := range links {
		b.WriteString(string(rune('5'+i)) + " 0 obj\n<< /Type /Annot /Subtype /Link /A << /S /URI /URI (" + l + ") >> >>\nendobj\n")
	}
	b.WriteString("trailer\n<< /Root 1 0 R >>\n%%EOF\n")
	return []byte(b.String())
}

func ics(desc string) string {
	return withDefaults("Subject: Invitation") + `MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/plain; charset=utf-8

You are invited.
--b1
Content-Type: text/calendar; charset=utf-8; method=REQUEST

BEGIN:VCALENDAR
BEGIN:VEVENT
SUMMARY:Meeting
DESCRIPTION:` + desc + `
END:VEVENT
END:VCALENDAR
--b1--
`
}

const smuggle = `<html><body><script>var b=new Blob([atob("TUFJTEdBVEU=")]);var a=document.createElement("a");a.href=URL.createObjectURL(b);a.download="x.zip";a.click();</script></body></html>`

func modernCases(t testing.TB) []ruleCase {
	long := strings.Repeat("This invoice covers the integration work and the licence for November. ", 5)
	return []ruleCase{
		{"HEUR-ATTACHMENT-SCRIPT", "script element in an HTML attachment", withAttachment("", "page.html", "text/html", []byte(`<html><script>var x=1;</script></html>`)), true, false},
		{"HEUR-ATTACHMENT-SCRIPT", "onload handler in an SVG", withAttachment("", "logo.svg", "image/svg+xml", []byte(`<svg xmlns="http://www.w3.org/2000/svg" onload="go()"></svg>`)), true, false},
		{"HEUR-ATTACHMENT-SCRIPT", "HTML report without script", withAttachment("", "report.html", "text/html", []byte(`<html><body><table><tr><td>99.9%</td></tr></table></body></html>`)), false, false},
		{"HEUR-ATTACHMENT-SCRIPT", "script in the HTML body, which mail clients do not run", htmlMsg("", `<p>Hi</p><script>var x=1;</script>`), false, false},

		{"HEUR-HTML-SMUGGLING", "Blob, atob, createObjectURL and a download", withAttachment("", "invoice.html", "text/html", []byte(smuggle)), true, false},
		{"HEUR-HTML-SMUGGLING", "data: URL offered as a download", withAttachment("", "s.html", "text/html", []byte(`<a href="data:application/zip;base64,UEsDBA==" download="s.zip">get</a>`)), true, false},
		{"HEUR-HTML-SMUGGLING", "script that only uses a Blob for a chart export, no decoding or download", withAttachment("", "chart.html", "text/html", []byte(`<script>var b = new Blob([csv]); console.log(b.size);</script>`)), false, false},
		{"HEUR-HTML-SMUGGLING", "data: image with a download attribute", withAttachment("", "pic.html", "text/html", []byte(`<a href="data:image/png;base64,iVBORw0KGgo=" download="p.png">save</a>`)), false, false},

		{"HEUR-ATTACHMENT-REDIRECT", "meta refresh to a credential page", withAttachment("", "doc.html", "text/html", []byte(`<meta http-equiv="refresh" content="0;url=https://login.evil.test/">`)), true, false},
		{"HEUR-ATTACHMENT-REDIRECT", "location.replace by script", withAttachment("", "doc.htm", "text/html", []byte(`<script>window.location.replace("https://login.evil.test/")</script>`)), true, false},
		{"HEUR-ATTACHMENT-REDIRECT", "comparison with location, no assignment", withAttachment("", "doc.htm", "text/html", []byte(`<script>if (location == "x") {}</script>`)), false, false},
		{"HEUR-ATTACHMENT-REDIRECT", "meta refresh in the HTML body (newsletters)", htmlMsg("", `<meta http-equiv="refresh" content="0;url=https://partner.test/"><p>Hi</p>`), false, false},

		{"HEUR-SCRIPT-OBFUSCATED", "split strings and escapes", withAttachment("", "o.html", "text/html", []byte(`<script>var w=window; w["at"+"ob"]; w["Bl"+"ob"]; w["crea"+"teObje"+"ctURL"]; var n="\x61\x62\x63";</script>`)), true, false},
		{"HEUR-SCRIPT-OBFUSCATED", "eval", withAttachment("", "o.html", "text/html", []byte(`<script>eval(s)</script>`)), true, false},
		{"HEUR-SCRIPT-OBFUSCATED", "plain script with one string join", withAttachment("", "o.html", "text/html", []byte(`<script>var s = "Hello, " + "world"; document.title = s;</script>`)), false, false},

		{"HEUR-SCRIPT-CLIPBOARD", "navigator.clipboard.writeText", withAttachment("", "c.html", "text/html", []byte(`<button onclick="navigator.clipboard.writeText('cmd /c echo test')">I'm not a robot</button>`)), true, false},
		{"HEUR-SCRIPT-CLIPBOARD", "script that reads, not writes, the page", withAttachment("", "c.html", "text/html", []byte(`<script>document.getElementById("x").innerText = "copy";</script>`)), false, false},

		{"HEUR-PASTE-AND-RUN", "Win+R and Ctrl+V", plain("", "To verify, press Win+R, then press CTRL+V and Enter."), true, false},
		{"HEUR-PASTE-AND-RUN", "Windows key + R spelled out, paste", plain("", "Press the Windows key + R on your keyboard and paste the code."), true, false},
		{"HEUR-PASTE-AND-RUN", "terminal, paste and a CAPTCHA pretext", plain("", "Complete the CAPTCHA: open Terminal and paste the line with Cmd + V."), true, false},
		{"HEUR-PASTE-AND-RUN", "developer notice: open a terminal and paste the commands", plain("", "Open a terminal in your project and paste the following commands:\n npm install"), false, false},
		{"HEUR-PASTE-AND-RUN", "Win+R to open a file share, nothing pasted", plain("", `Press Win+R and type \\fileserver\scans to open the scan folder.`), false, false},

		{"HEUR-URL-DANGEROUS-SCHEME", "search-ms link", htmlMsg("", `<a href="search-ms:query=x&amp;crumb=location:%5C%5Cfiles.evil.test%5Cs">open</a>`), true, true},
		{"HEUR-URL-DANGEROUS-SCHEME", "javascript link", htmlMsg("", `<a href="javascript:alert(1)">open</a>`), true, true},
		{"HEUR-URL-DANGEROUS-SCHEME", "UNC path to an outside server", htmlMsg("", `<a href="\\files.evil.test@SSL\DavWWWRoot\x.lnk">scan</a>`), true, false},
		{"HEUR-URL-DANGEROUS-SCHEME", "intranet file share in plain text", plain("", `The scans are in \\fileserver\scans as usual.`), false, false},
		{"HEUR-URL-DANGEROUS-SCHEME", "mailto, tel and an inline data image", htmlMsg("", `<a href="mailto:a@partner.test">mail</a> <a href="tel:+15550100">call</a> <img src="data:image/png;base64,iVBORw0KGgo=">`), false, false},

		{"HEUR-CALLBACK-PHONE", "renewal charge, call to cancel, no link", plain("", "Your subscription was renewed. Amount charged: USD 499.99. If you did not authorize this, call +1 (555) 010-0147 to cancel."), true, false},
		{"HEUR-CALLBACK-PHONE", "helpdesk with a phone number", plain("", "Your case is resolved. If the problem comes back, call +1 (555) 010-0123."), false, false},
		{"HEUR-CALLBACK-PHONE", "genuine renewal with a link to the account page", htmlMsg("", `<p>Your subscription renewed, $49.99 charged. To cancel, call +1 (555) 010-0100 or visit <a href="https://shop.partner.test/account">your account</a>.</p>`), false, false},

		{"HEUR-ARCHIVE-PASSWORD", "ZIP with the password in the body", strings.Replace(withAttachment("", "docs.zip", "application/zip", zipOf(t, "a.pdf", "x")), "Please find the file attached.", "The archive is protected. Password: 7781", 1), true, false},
		{"HEUR-ARCHIVE-PASSWORD", "ZIP and a password reset notice", strings.Replace(withAttachment("", "docs.zip", "application/zip", zipOf(t, "a.pdf", "x")), "Please find the file attached.", "Your password reset was completed.", 1), false, false},
		{"HEUR-ARCHIVE-PASSWORD", "password in the body without an archive", plain("", "The password: 7781"), false, false},

		{"HEUR-ATTACHMENT-RISKY-CONTAINER", "OneNote section", withAttachment("", "PO-5521.one", "application/octet-stream", []byte("\xe4\x52\x5c\x7b")), true, false},
		{"HEUR-ATTACHMENT-RISKY-CONTAINER", "RDP file inside a ZIP", withAttachment("", "c.zip", "application/zip", zipOf(t, "connect.rdp", "full address:s:198.51.100.1")), true, false},
		{"HEUR-ATTACHMENT-RISKY-CONTAINER", "an ordinary document named .one.pdf", withAttachment("", "page.one.pdf", "application/pdf", pdfPayload), false, false},

		{"HEUR-ARCHIVE-EXECUTABLE", "script inside a ZIP", withAttachment("", "inv.zip", "application/zip", zipOf(t, "inv.pdf.js", "WScript.Echo(1)")), true, false},
		{"HEUR-ARCHIVE-EXECUTABLE", "program inside a ZIP, found by content", withAttachment("", "inv.zip", "application/zip", zipOf(t, "inv.pdf", string(pePayload))), true, false},
		{"HEUR-ARCHIVE-EXECUTABLE", "ZIP of documents", withAttachment("", "docs.zip", "application/zip", zipOf(t, "a.pdf", "%PDF-1.4", "b.csv", "a,b\n")), false, false},
		{"HEUR-ARCHIVE-EXECUTABLE", "Word document (a ZIP inside) is not listed", withAttachment("", "x.docx", "application/vnd.openxmlformats-officedocument.wordprocessingml.document", zipOf(t, "[Content_Types].xml", "<Types/>", "word/document.xml", "<w/>", "evil.js", "x")), false, false},

		{"HEUR-TEXT-OBFUSCATION", "zero-width spaces inside words", plain("", "Your pass\u200bword exp\u200bires, ver\u200bify your acc\u200bount."), true, false},
		{"HEUR-TEXT-OBFUSCATION", "Cyrillic letters inside English words", plain("", "Yоur pаsswоrd expirеs tоdаy."), true, false},
		{"HEUR-TEXT-OBFUSCATION", "letters as numeric references", htmlMsg("", strings.Repeat("&#86;&#101;&#114;&#105;&#102;&#121;", 5)), true, false},
		{"HEUR-TEXT-OBFUSCATION", "Russian text with Latin brand names", plain("", "Добрый день! Отчёт по проекту Scalemail и счёт от Partner Ltd во вложении."), false, false},
		{"HEUR-TEXT-OBFUSCATION", "Persian text with zero-width non-joiners", plain("", "می\u200cخواهم این نامه را بفرستم و می\u200cروم."), false, false},
		{"HEUR-TEXT-OBFUSCATION", "typographic entities", htmlMsg("", "It&#8217;s Q4 &#8211; see &quot;report&quot; &amp; notes &#169;"), false, false},

		{"HEUR-URL-REDIRECT", "open redirect through a search engine", htmlMsg("", `<a href="https://www.google.com/url?q=https%3A%2F%2Flogin.evil.test%2F&amp;sa=D">doc</a>`), true, true},
		{"HEUR-URL-REDIRECT", "search engine redirect to the sender's own domain", htmlMsg("From: HR <hr@evil.test>", `<a href="https://www.google.com/url?q=https://hr.evil.test/">enrol</a>`), true, true},
		{"HEUR-URL-REDIRECT", "Google's own mail with a redirect link", htmlMsg("From: Docs <comments-noreply@google.com>", `<a href="https://www.google.com/url?q=https://partner.test/doc">doc</a>`), false, false},
		{"HEUR-URL-REDIRECT", "redirect parameter to a third party", htmlMsg("", `<a href="https://track.mailer.example/r?url=https%3A%2F%2Flogin.evil.test%2F">doc</a>`), true, false},
		{"HEUR-URL-REDIRECT", "newsletter tracker leading to the sender's own site", htmlMsg("", `<a href="https://click.mailer.example/r?u=https%3A%2F%2Fwww.partner.test%2Fblog">blog</a>`), false, false},
		{"HEUR-URL-REDIRECT", "redirect back to our own domain", htmlMsg("", `<a href="https://www.google.com/url?q=https://portal.corp.test/">portal</a>`), false, false},

		{"HEUR-OAUTH-CONSENT", "authorize URL asking for mail access", htmlMsg("", `<a href="https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=x&amp;redirect_uri=https%3A%2F%2Fapp.evil.test%2Fcb&amp;scope=Mail.Read%20offline_access">approve</a>`), true, false},
		{"HEUR-OAUTH-CONSENT", "sign-in link with only basic scopes", htmlMsg("", `<a href="https://login.microsoftonline.com/common/oauth2/v2.0/authorize?client_id=x&amp;scope=openid%20profile">sign in</a>`), false, false},

		{"HEUR-DEVICE-CODE", "device login page and a code", plain("", "Go to https://microsoft.com/devicelogin and enter the code KXLM-QPTR."), true, false},
		{"HEUR-DEVICE-CODE", "one-time code without a device login page", plain("", "Your verification code is 482913. It expires in 10 minutes."), false, false},

		{"HEUR-CALENDAR-LURE", "invitation with pressure wording and a link", ics(`Verify your account here: https://payroll.evil.test/login\nFailure to comply delays your salary.`), true, false},
		{"HEUR-CALENDAR-LURE", "invitation with a meeting link", ics(`Agenda: Q4 figures\nJoin: https://meet.partner.test/j/4881207`), false, false},

		{"HEUR-PDF-LINK-ONLY", "PDF with one line and a link", withAttachment("", "doc.pdf", "application/pdf", pdfWith([]string{"Click to view the document."}, "https://docs.evil.test/v")), true, false},
		{"HEUR-PDF-LINK-ONLY", "invoice PDF with text and a link", withAttachment("", "inv.pdf", "application/pdf", pdfWith([]string{long}, "https://billing.partner.test/inv")), false, false},
		{"HEUR-PDF-LINK-ONLY", "short PDF linking to our own domain", withAttachment("", "doc.pdf", "application/pdf", pdfWith([]string{"Open the portal."}, "https://portal.corp.test/")), false, false},
	}
}

// TestFoldTextDeconfuses: look-alike letters and zero-width characters do
// not hide phrases from the phrase rules, and other scripts stay intact.
func TestFoldTextDeconfuses(t *testing.T) {
	for in, want := range map[string]string{
		"Vеrify yоur аccоunt":          "verify your account",
		"pass\u200bword exp\u200bires": "password expires",
		"Добрый день":                  "добрый день",
		"Ρассказ":                      "ρассказ", // Greek Rho in a Cyrillic word: no Latin letter, unchanged
	} {
		if got := foldText(in); got != want {
			t.Errorf("foldText(%q) = %q, want %q", in, got, want)
		}
	}
	p := newLab(t)
	m := prepare(t, plain("Subject: Yоur pаsswоrd expirеs tоdаy", "Vеrify yоur аccоunt within 24 hоurs."))
	if got, _ := analyze(t, p, m); got["HEUR-URGENCY"].RuleID == "" {
		t.Errorf("urgency not seen through homoglyphs: %v", got)
	}
}
