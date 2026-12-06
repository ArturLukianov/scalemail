package extract

import (
	"reflect"
	"strings"
	"testing"

	"github.com/gabriel-vasile/mimetype"
)

func TestScanText(t *testing.T) {
	tests := []struct {
		in      string
		urls    []string
		emails  []string
		domains []string
	}{
		{in: "see https://a.test/x.", urls: []string{"https://a.test/x"}},
		{in: "<https://a.test/x>, and (http://b.test/y)", urls: []string{"https://a.test/x", "http://b.test/y"}},
		{in: "hxxp://bad[.]test/p", urls: []string{"hxxp://bad[.]test/p"}},
		{in: "HXXPS[:]//bad(.)test", urls: []string{"HXXPS[:]//bad(.)test"}},
		{in: "evil[dot]test is bad", domains: []string{"evil.test"}},
		{in: "mail x.y@corp.test or mailto:z@corp.test?subject=1", emails: []string{"x.y@corp.test", "z@corp.test"}},
		{in: "user[@]evil[.]test", emails: []string{"user@evil.test"}},
		{in: "version 1.2.3 report.pdf a.b example.com", urls: nil},
		{in: "ftp://files.test/a and file://server.test/share", urls: []string{"ftp://files.test/a", "file://server.test/share"}},
		{in: "http://[2001:db8::1]:8080/x", urls: []string{"http://[2001:db8::1]:8080/x"}},
		{in: "https://bank.test@evil.test/login", urls: []string{"https://bank.test@evil.test/login"}},
		{in: "текст https://пример.рф/путь, конец", urls: []string{"https://пример.рф/путь"}},
	}
	for _, tt := range tests {
		got := scanText(tt.in, 100)
		var urls []string
		for _, u := range got.URLs {
			urls = append(urls, u.Value)
		}
		if !reflect.DeepEqual(urls, tt.urls) || !reflect.DeepEqual(got.Emails, tt.emails) || !reflect.DeepEqual(got.Domains, tt.domains) {
			t.Errorf("scanText(%q) = urls %q emails %q domains %q", tt.in, urls, got.Emails, got.Domains)
		}
	}
}

func TestRefang(t *testing.T) {
	tests := map[string]string{
		"hxxp://a[.]b":         "http://a.b",
		"hXXps[://]a(.)b{.}c":  "https://a.b.c",
		"fxp://a[dot]b":        "ftp://a.b",
		"x[at]y[.]z":           "x@y.z",
		"https://plain.test/x": "https://plain.test/x",
		"[link](x)":            "[link](x)",
	}
	for in, want := range tests {
		if got := refang(in); got != want {
			t.Errorf("refang(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestAnalyzeHTML(t *testing.T) {
	src := `<html><head><base href="https://base.test/dir/"><meta http-equiv="refresh" content="0; url=https://refresh.test/">
<title>t</title><script>var x = "https://script.test/"</script></head>
<body bgcolor="#ffffff"><h1>Title</h1><p>One<br>two&nbsp;three &amp; four</p>
<div hidden>h1</div><span style="font-size:0px">h2</span><span style="FONT-SIZE: 1px">h3</span>
<span style="visibility:hidden">h4</span><span style="opacity:0">h5</span><font color="#FFFFFF">h6</font>
<div style="background:#000"><span style="color:rgb(255,255,255)">shown</span></div>
<a href="rel/page.html"><b>bold</b> link</a><a href="https://x.test/" style="display:none">hidden link</a>
<iframe src="https://frame.test/"></iframe><div style="background-image:url('https://css.test/bg.png')"></div>
<form><input type=PASSWORD><button formaction="https://fa.test/">go</button></form>
</body></html>`
	res := analyzeHTML(src, 1<<20)
	if !strings.HasPrefix(res.Text, "Title\nOne\ntwo three & four") {
		t.Errorf("text = %q", res.Text)
	}
	for _, h := range []string{"h1", "h2", "h3", "h4", "h5", "h6", "hidden link"} {
		if strings.Contains(res.Text, h+" ") || strings.HasSuffix(res.Text, h) {
			t.Errorf("%q visible: %q", h, res.Text)
		}
		if !strings.Contains(res.Hidden, h) {
			t.Errorf("%q not in hidden text %q", h, res.Hidden)
		}
	}
	if !strings.Contains(res.Text, "shown") || strings.Contains(res.Text, "script.test") || strings.Contains(res.Text, "Title\nt") {
		t.Errorf("text = %q", res.Text)
	}
	if res.Base != "https://base.test/dir/" || res.Forms != 1 || res.PasswordFields != 1 {
		t.Errorf("base %q forms %d password %d", res.Base, res.Forms, res.PasswordFields)
	}
	links := map[string]htmlLink{}
	for _, l := range res.Links {
		links[l.URL] = l
	}
	for _, u := range []string{"https://refresh.test/", "rel/page.html", "https://x.test/", "https://frame.test/", "https://css.test/bg.png", "https://fa.test/"} {
		if _, ok := links[u]; !ok {
			t.Errorf("link %q missing from %v", u, res.Links)
		}
	}
	if l := links["rel/page.html"]; l.Text != "bold link" || l.Tag != "a" {
		t.Errorf("relative link = %+v", l)
	}
	if !links["https://x.test/"].Hidden {
		t.Error("hidden link not marked")
	}

	c := &urlCollector{em: newEmitter(100), hosts: map[string]bool{}}
	c.html(src, "body.html", DefaultLimits())
	var resolved bool
	for _, a := range c.em.out {
		if a.Value == "rel/page.html" && a.Attrs["effective"] == "https://base.test/dir/rel/page.html" {
			resolved = true
		}
	}
	if !resolved {
		t.Errorf("relative link not resolved against <base>\n%v", c.em.out)
	}
}

func TestAnalyzeHTMLLimits(t *testing.T) {
	res := analyzeHTML("<p>"+strings.Repeat("word ", 1000)+"</p>", 100)
	if !res.Truncated || len(res.Text) > 100 {
		t.Errorf("truncated=%v len=%d", res.Truncated, len(res.Text))
	}
	deep := strings.Repeat("<div>", 100000) + "x" + strings.Repeat("</div>", 100000)
	if res := analyzeHTML(deep, 100); res.Text != "x" || !res.Flat {
		t.Errorf("deep nesting: %q flat=%v", res.Text, res.Flat)
	}
	deep = strings.Repeat("<div>", 600) + `<script>s</script><a href="https://deep.test/">go <b>there</b></a>`
	res = analyzeHTML(deep, 100)
	if len(res.Links) != 1 || res.Links[0].Text != "go there" || res.Text != "go there" {
		t.Errorf("flat fallback: %+v", res)
	}
}

func TestTypeMismatch(t *testing.T) {
	pdf := []byte("%PDF-1.7\n")
	exe := append([]byte("MZ"), make([]byte, 200)...)
	zip := []byte("PK\x03\x04\x14\x00\x00\x00\x08\x00")
	tests := []struct {
		head           []byte
		declared, name string
		want           bool
	}{
		{pdf, "application/pdf", "a.pdf", false},
		{pdf, "application/octet-stream", "a.pdf", false},
		{pdf, "application/x-pdf", "A.PDF", false},
		{exe, "application/pdf", "invoice.pdf", true},
		{exe, "application/octet-stream", "invoice.pdf", true},
		{exe, "application/x-msdownload", "setup.exe", false},
		{exe, "application/octet-stream", "noext", false},
		{zip, "application/vnd.openxmlformats-officedocument.wordprocessingml.document", "a.docx", false},
		{zip, "application/zip", "a.zip", false},
		{zip, "image/jpeg", "a.jpg", true},
		{[]byte("plain words"), "application/pdf", "a.pdf", false}, // text detects as generic
	}
	for _, tt := range tests {
		m, typ := detectType(tt.head)
		if got := typeMismatch(m, typ, tt.declared, tt.name); got != tt.want {
			t.Errorf("%s declared %s name %s: mismatch=%v, want %v", typ, tt.declared, tt.name, got, tt.want)
		}
	}
	if m := mimetype.Detect(exe); m.Extension() != ".exe" {
		t.Errorf("exe detected as %s", m)
	}
}

func TestSanitize(t *testing.T) {
	if got := sanitize(" a\x00b\r\nc\u0085d\xff ", 100); got != "abcd�" {
		t.Errorf("sanitize = %q", got)
	}
	if got := sanitize(strings.Repeat("é", 10), 5); got != "éé" {
		t.Errorf("sanitize cut = %q", got)
	}
}
