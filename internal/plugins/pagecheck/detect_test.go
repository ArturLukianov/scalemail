package pagecheck

import (
	"net/url"
	"os"
	"strings"
	"testing"

	"scalemail/internal/core"
)

// labOrg mirrors the company context of lab/gateway.yaml.
var labOrg = &core.OrgContext{
	Name:     "Corp Test Ltd",
	Domains:  []string{"corp.test"},
	Partners: []core.OrgPartner{{Name: "Partner Test GmbH", Domains: []string{"partner.test"}}},
	Services: []core.OrgService{
		{Name: "Corp Login", Domains: []string{"login.corp.test"}},
		{Name: "Lumen ID", Domains: []string{"lumenid.test"}},
	},
}

// judgePage analyses html as if fetched from final, reached through chain.
func judgePage(t *testing.T, html, final string, chain ...string) verdict {
	t.Helper()
	return judgeWith(t, html, final, judgeContext{listed: newListed(labOrg, nil)}, "", chain...)
}

func judgeWith(t *testing.T, html, final string, jc judgeContext, ext string, chain ...string) verdict {
	t.Helper()
	u, err := url.Parse(final)
	if err != nil {
		t.Fatal(err)
	}
	r := &Result{URL: final, FinalURL: final, Chain: append(chain, final), Status: 200, ContentType: "text/html", Body: []byte(html)}
	return judge(r, analyze(r.Body, u, r.ContentType), ext, jc)
}

func rulesOf(v verdict) map[string]int {
	out := map[string]int{}
	for _, f := range v.findings {
		out[f.rule] = f.score
	}
	return out
}

func readLab(t *testing.T, name string) string {
	b, err := os.ReadFile("../../../lab/www/evil/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestLabPages(t *testing.T) {
	v := judgePage(t, readLab(t, "verify/index.html"), "http://www.evil.test/verify/")
	if r := rulesOf(v); r[RuleFakeCaptcha] != 7 || len(r) != 1 {
		t.Errorf("fake captcha page: %+v", v.findings)
	}
	v = judgePage(t, readLab(t, "login/index.html"), "http://login.evil.test/login/")
	if r := rulesOf(v); r[RuleCredentialForm] != 7 || len(r) != 1 {
		t.Errorf("fake login page (names Corp Login, posts elsewhere): %+v", v.findings)
	}
	v = judgePage(t, readLab(t, "index.html"), "http://www.evil.test/")
	if len(v.findings) != 0 || v.unknown {
		t.Errorf("harmless page: %+v", v)
	}
}

const realCaptchaPage = `<html><head><title>Contact us</title>
<script src="https://www.google.com/recaptcha/api.js" async defer></script></head>
<body><h1>Contact form</h1><form action="/send" method="post"><textarea name="msg"></textarea>
<div class="g-recaptcha" data-sitekey="x"></div><p>Please confirm you are not a robot before sending.</p>
<button>Send</button></form></body></html>`

const docsPage = `<html><head><title>Installing the CLI</title></head><body>
<h1>Install</h1><p>Open a terminal and paste the following command to install the tool:</p>
<pre><code id="cmd">curl -fsSL https://get.tool.example/install.sh | sh</code></pre>
<button onclick="navigator.clipboard.writeText(document.getElementById('cmd').innerText)">Copy</button>
<p>Then run tool --version to check the installation. See the changelog for the release notes.</p></body></html>`

func TestClickFix(t *testing.T) {
	cases := []struct {
		name, html string
		want       map[string]int
	}{
		{"captcha with clipboard write only", `<html><title>Security check</title><body>
			<div class="cf-turnstile-fake">Checking if you are human</div><p>Verify you are human to continue to the document.</p>
			<script>document.querySelector('div').addEventListener('click', function(){ navigator["clipboard"].writeText("echo lab") })</script></body></html>`,
			map[string]int{RuleFakeCaptcha: 7}},
		{"captcha with run steps, clipboard in an external script not fetched", `<html><title>Verification</title><body>
			<p>I am not a robot</p><p>Press Win + R, then Ctrl + V and Enter to complete the verification.</p>
			<script src="/c.js"></script></body></html>`,
			map[string]int{RuleFakeCaptcha: 7}},
		{"run steps without captcha", `<html><title>Fix the display</title><body><p>The document cannot be shown.
			Press the Windows logo key + R, paste with CTRL+V and press Enter to repair the font cache.</p></body></html>`,
			map[string]int{RulePasteAndRun: 6}},
		{"real captcha near miss", realCaptchaPage, map[string]int{}},
		{"documentation with a copy button near miss", docsPage, map[string]int{}},
		{"captcha look without any action near miss", `<html><title>Checking your browser</title><body>
			<p>Verify you are human. This takes a few seconds and the page reloads by itself.</p></body></html>`, map[string]int{}},
		{"Russian captcha with run steps", `<html><title>Проверка безопасности</title><body>
			<p>Подтвердите, что вы не робот.</p><p>Нажмите Win и R, затем вставьте команду (Ctrl+V) в окно «Выполнить» и нажмите Enter.</p></body></html>`,
			map[string]int{RuleFakeCaptcha: 7}},
		{"Russian terminal steps without captcha words", `<html><title>Документ не открывается</title><body>
			<p>Чтобы исправить ошибку отображения, откройте командную строку, вставьте строку ниже и нажмите Enter.</p></body></html>`,
			map[string]int{RulePasteAndRun: 6}},
		{"Chinese captcha with run steps", `<html><title>安全验证</title><body>
			<p>请完成人机验证，证明您不是机器人。</p><p>按 Windows 键加 R，粘贴验证码并按回车。</p></body></html>`,
			map[string]int{RuleFakeCaptcha: 7}},
		{"Russian documentation near miss", `<html><title>Установка утилиты</title><body>
			<p>Откройте терминал и вставьте команду установки, затем проверьте версию.</p></body></html>`, map[string]int{}},
		{"Chinese documentation near miss", `<html><title>安装说明</title><body>
			<p>打开终端，粘贴下面的安装命令，然后检查版本号。</p></body></html>`, map[string]int{}},
	}
	for _, c := range cases {
		v := judgePage(t, c.html, "https://pages.zz.test/x")
		got := rulesOf(v)
		if len(got) != len(c.want) {
			t.Errorf("%s: got %v, want %v (%+v)", c.name, got, c.want, v.findings)
			continue
		}
		for k, s := range c.want {
			if got[k] != s {
				t.Errorf("%s: %s scored %d, want %d", c.name, k, got[k], s)
			}
		}
	}
	// The external script carries the clipboard code; only fetch_scripts sees it.
	html := `<html><title>Just a moment</title><body><div class="captcha-holder">Verify you are human</div><script src="/v.js"></script></body></html>`
	jc := judgeContext{listed: newListed(labOrg, nil)}
	if v := judgeWith(t, html, "https://pages.zz.test/", jc, ""); len(v.findings) != 0 {
		t.Errorf("without the script: %+v", v.findings)
	}
	if v := judgeWith(t, html, "https://pages.zz.test/", jc, `navigator.clipboard.writeText("powershell -w hidden -enc AAAA")`); rulesOf(v)[RuleFakeCaptcha] != 7 ||
		!strings.Contains(v.findings[0].evidence, "powershell") {
		t.Errorf("with the script: %+v", v.findings)
	}
}

func TestCredentialForm(t *testing.T) {
	login := func(title, action string) string {
		return `<html><title>` + title + `</title><body><h1>` + title + `</h1><p>Sign in to continue to your account settings page.</p>
			<form method="post" action="` + action + `"><input name="u"><input type="password" name="p"><button>Sign in</button></form></body></html>`
	}
	cases := []struct {
		name, html, final string
		want              int // 0: no finding
	}{
		{"foreign host", login("Members area", "/login"), "https://members.zz.test/", 5},
		{"posts to another domain", login("Members area", "https://collect.other.test/p"), "https://members.zz.test/", 6},
		{"names a listed service", login("Corp Login", "/login"), "https://corp-login.zz.test/", 7},
		{"names the organisation", login("Corp Test Ltd staff portal", "/login"), "https://portal.zz.test/", 7},
		{"names a brand", login("Microsoft 365", "/login"), "https://m365-auth.zz.test/", 7},
		{"genuine listed service near miss", login("Corp Login", "/login"), "https://login.corp.test/", 0},
		{"genuine brand near miss", login("Microsoft 365", "/login"), "https://login.microsoftonline.com/", 0},
		{"partner's own login near miss", login("Partner Test GmbH extranet", "/login"), "https://extranet.partner.test/", 0},
		{"no password near miss", `<html><title>Search</title><body><form action="/s"><input name="q"></form><p>Search the catalogue for products and prices.</p></body></html>`, "https://shop.zz.test/", 0},
	}
	for _, c := range cases {
		got := rulesOf(judgePage(t, c.html, c.final))[RuleCredentialForm]
		if got != c.want {
			t.Errorf("%s: score %d, want %d", c.name, got, c.want)
		}
	}
	// The sender's own login page, mail authenticated by DMARC.
	jc := judgeContext{listed: newListed(labOrg, nil), senderDomain: "zz.test"}
	if v := judgeWith(t, login("Saas", "/login"), "https://app.saas.zz.test/", jc, ""); len(v.findings) != 0 {
		t.Errorf("sender's own login page: %+v", v.findings)
	}
}

func TestDownloadScript(t *testing.T) {
	smuggle := `<html><body><p>Your document is downloading. Open it when the download finishes.</p><script>
		var b = atob("` + strings.Repeat("QUJD", 20) + `"); var a = new Uint8Array(b.length);
		var blob = new Blob([a], {type: "application/octet-stream"}); var l = document.createElement("a");
		l.href = URL.createObjectURL(blob); l.download = "invoice.iso"; l.click();</script></body></html>`
	if got := rulesOf(judgePage(t, smuggle, "https://docs.zz.test/"))[RuleDownloadScript]; got != 5 {
		t.Errorf("smuggling page: %d", got)
	}
	dataLink := `<html><body><p>Click below to save the statement to your computer now.</p><a download="s.html" href="data:text/html;base64,PGh0bWw+">Save</a></body></html>`
	if got := rulesOf(judgePage(t, dataLink, "https://docs.zz.test/"))[RuleDownloadScript]; got != 5 {
		t.Errorf("data: download: %d", got)
	}
	preview := `<html><body><p>Choose a picture to preview it before upload to the gallery page.</p><script>
		input.onchange = function(){ img.src = URL.createObjectURL(new Blob([input.files[0]])) }</script></body></html>`
	if got := rulesOf(judgePage(t, preview, "https://gallery.zz.test/")); len(got) != 0 {
		t.Errorf("image preview near miss: %v", got)
	}
}

func TestRedirectChain(t *testing.T) {
	page := `<html><body><p>Welcome to our site, the home of the spring catalogue and prices.</p></body></html>`
	if got := rulesOf(judgePage(t, page, "https://landing.other.test/", "https://track.zz.test/c?id=1"))[RuleRedirectChain]; got != 2 {
		t.Errorf("cross-domain redirect: %d", got)
	}
	if got := rulesOf(judgePage(t, page, "https://www.zz.test/home", "http://zz.test/"))[RuleRedirectChain]; got != 0 {
		t.Errorf("same-domain redirect near miss: %d", got)
	}
	if got := rulesOf(judgePage(t, page, "http://198.51.100.7/", "https://www.zz.test/"))[RuleRedirectChain]; got != 2 {
		t.Errorf("redirect to an IP: %d", got)
	}
	meta := `<html><head><meta http-equiv="refresh" content="0; url='https://elsewhere.test/x'"></head><body><p>Redirecting you to the new location of the page.</p></body></html>`
	if got := rulesOf(judgePage(t, meta, "https://www.zz.test/"))[RuleRedirectChain]; got != 2 {
		t.Errorf("meta refresh: %d", got)
	}
}

func TestUnknownPage(t *testing.T) {
	v := judgePage(t, `<html><head><script src="/app.js"></script></head><body><div id="root"></div></body></html>`, "https://app.zz.test/")
	if !v.unknown || len(v.findings) != 0 {
		t.Errorf("script-only page: %+v", v)
	}
}

func TestAnalyzeBounds(t *testing.T) {
	big := "<html><title>" + strings.Repeat("t", 5000) + "</title><body>" + strings.Repeat("<p>word</p>", 50000) +
		"<script>" + strings.Repeat("x", 2<<20) + "</script>" + strings.Repeat(`<form action="/a"></form>`, 200) + "</body></html>"
	u, _ := url.Parse("https://x.test/")
	pg := analyze([]byte(big), u, "text/html")
	if len(pg.Text) > maxText || len(pg.Script) > maxScript+100 || len(pg.Forms) > maxForms || len(pg.Title) > maxTitle+10 {
		t.Errorf("bounds: text %d script %d forms %d title %d", len(pg.Text), len(pg.Script), len(pg.Forms), len(pg.Title))
	}
	pt := analyze([]byte("Press Win+R and paste"), u, "text/plain")
	if pt.Text != "Press Win+R and paste" {
		t.Errorf("plain text: %q", pt.Text)
	}
}

func FuzzAnalyze(f *testing.F) {
	f.Add([]byte(realCaptchaPage), "text/html")
	f.Add([]byte(docsPage), "text/html")
	f.Add([]byte(`<base href="javascript:x"><form action=//a><input type=password><meta http-equiv=refresh content="0;url=//b">`), "text/html")
	f.Add([]byte("plain"), "text/plain")
	u, _ := url.Parse("https://x.test/a/b")
	jc := judgeContext{listed: newListed(labOrg, []string{"skip.test"})}
	f.Fuzz(func(t *testing.T, body []byte, ct string) {
		pg := analyze(body, u, ct)
		if len(pg.Text) > maxText || len(pg.Script) > maxScript+(64<<10) {
			t.Fatalf("unbounded: text %d script %d", len(pg.Text), len(pg.Script))
		}
		r := &Result{URL: u.String(), FinalURL: u.String(), Chain: []string{u.String()}, Status: 200}
		v := judge(r, pg, "", jc)
		for _, f := range v.findings {
			if f.score <= 0 || f.score >= 10 {
				t.Fatalf("score %d", f.score)
			}
		}
	})
}
