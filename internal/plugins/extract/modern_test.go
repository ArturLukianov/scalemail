package extract

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"strings"
	"testing"

	"scalemail/internal/core"
)

func TestAnalyzeActive(t *testing.T) {
	cases := []struct {
		name, src string
		want      map[string]string // attrs that must be present (value "" = any)
		absent    []string
	}{
		{"smuggling page", `<script>var b=new Blob([atob("` + strings.Repeat("QUJD", 30) + `")]);a.href=URL.createObjectURL(b);a.download="x.iso";a.click();</script>`,
			map[string]string{"scripts": "1", "js_blob": "1", "js_object_url": "1", "js_decode": "", "js_download": "", "base64_max": "90"}, []string{"js_obfuscation", "js_clipboard"}},
		{"split strings and escapes", `<script>w["Bl"+"ob"]; w["crea"+"teObjectURL"]; var n="\x61tob";</script>`,
			map[string]string{"js_blob": "1", "js_object_url": "1", "js_decode": "1", "js_obfuscation": ""}, nil},
		{"handler and javascript: link", `<svg onload="location='https://x.test/'"><a xlink:href="javascript:go()">x</a></svg>`,
			map[string]string{"event_handlers": "1", "javascript_urls": "1", "js_redirect": "1"}, []string{"scripts"}},
		{"clipboard", `<button onclick="navigator.clipboard.writeText('x')">ok</button>`, map[string]string{"js_clipboard": ""}, nil},
		{"meta refresh", `<meta http-equiv="Refresh" content="0; URL='https://x.test/a'">`, map[string]string{"meta_refresh": "https://x.test/a"}, nil},
		{"data download", `<a href="data:application/zip;base64,UEsDBA==" download>z</a>`, map[string]string{"data_downloads": "1"}, nil},
		{"entities", strings.Repeat("&#86;&#x65;", 15) + "&#8217;&nbsp;", map[string]string{"letter_refs": "30"}, nil},
		{"plain document", `<html><body><p>Blob and location words in text, atob too.</p><img src="data:image/png;base64,AAAA" download></body></html>`,
			nil, []string{"scripts", "js_blob", "js_decode", "data_downloads", "letter_refs", "meta_refresh"}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			got := map[string]string{}
			analyzeActive(c.src).attrs(got)
			for k, v := range c.want {
				if g, ok := got[k]; !ok || v != "" && g != v {
					t.Errorf("%s = %q, want %q (all: %v)", k, g, v, got)
				}
			}
			for _, k := range c.absent {
				if _, ok := got[k]; ok {
					t.Errorf("%s set: %v", k, got)
				}
			}
		})
	}
}

func testZip(t testing.TB, files ...string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := 0; i+1 < len(files); i += 2 {
		w, _ := zw.Create(files[i])
		w.Write([]byte(files[i+1]))
	}
	zw.Close()
	return buf.Bytes()
}

func TestListZip(t *testing.T) {
	z := testZip(t, "dir/", "", "a.js", "WScript.Echo(1)", "b.exe", "MZ\x90\x00")
	m, more := listZip(z, "x.zip")
	if more || len(m) != 2 || m[0].Name != "a.js" || string(m[1].Head[:2]) != "MZ" {
		t.Fatalf("members %+v", m)
	}
	if m, _ := listZip(z, "report.docx"); m != nil {
		t.Error("an Office file must not be listed")
	}
	if m, _ := listZip([]byte("PK\x03\x04 broken"), "x.zip"); m != nil {
		t.Error("broken archive listed")
	}
	// A bomb: the claimed size is reported, only the head is inflated.
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, _ := zw.Create("big.txt")
	w.Write(bytes.Repeat([]byte("A"), 8<<20))
	zw.Close()
	m, _ = listZip(buf.Bytes(), "b.zip")
	if len(m) != 1 || m[0].Size != 8<<20 || len(m[0].Head) != zipHeadBytes {
		t.Errorf("bomb member %+v", m)
	}
}

func flate(s string) string {
	var b bytes.Buffer
	w := zlib.NewWriter(&b)
	w.Write([]byte(s))
	w.Close()
	return b.String()
}

func TestScanPDF(t *testing.T) {
	objstm := flate("5 0 << /Type /Annot /A << /S /URI /URI (https://b.test/\\(x\\)) >> >>")
	content := flate("BT (Hello) Tj [(Wor) -20 (ld)] TJ ET")
	pdf := "%PDF-1.7\n1 0 obj\n<< /OpenAction 2 0 R /Names << /J#61vaScript 3 0 R >> >>\nendobj\n" +
		"2 0 obj\n<< /S /URI /URI <68747470733a2f2f612e74657374> >>\nendobj\n" +
		"4 0 obj\n<< /Type /ObjStm /Filter /FlateDecode /Length 9 >>\nstream\n" + objstm + "\nendstream\nendobj\n" +
		"6 0 obj\n<< /Filter /FlateDecode >>\nstream\n" + content + "\nendstream\nendobj\n%%EOF"
	info := scanPDF([]byte(pdf), 1<<20, 1<<20)
	if len(info.URIs) != 2 || info.URIs[0] != "https://a.test" || info.URIs[1] != "https://b.test/(x)" {
		t.Errorf("URIs %q", info.URIs)
	}
	if !info.JavaScript || !info.OpenAction || info.Launch {
		t.Errorf("flags %+v", info)
	}
	if !strings.Contains(info.Text, "Hello") || !strings.Contains(info.Text, "World") {
		t.Errorf("text %q", info.Text)
	}
	if info := scanPDF([]byte("%PDF-1.4 stream\nnothing"), 1, 1); len(info.URIs) != 0 || info.Text != "" {
		t.Errorf("garbage gave %+v", info)
	}
}

func TestICSText(t *testing.T) {
	src := "BEGIN:VEVENT\r\nDESCRIPTION:Join: https://meet.example/j/12\r\n 34?p=1\\, then\\nreply\r\nDTSTART:20261208T100000Z\r\nLOCATION:Room 1\r\nEND:VEVENT\r\n"
	got := icsText(src, 1000)
	if !strings.Contains(got, "https://meet.example/j/1234?p=1, then\nreply") || !strings.Contains(got, "Room 1") || strings.Contains(got, "DTSTART") {
		t.Errorf("icsText = %q", got)
	}
}

func TestSchemes(t *testing.T) {
	for raw, want := range map[string]string{
		`\\files.evil.test@SSL@443\DavWWWRoot\a\b.lnk`: "file://files.evil.test/DavWWWRoot/a/b.lnk",
		`\\198.51.100.1\share`:                         "file://198.51.100.1/share",
		`\\`:                                           "",
		`\\bad host\x`:                                 "",
	} {
		if got := uncURL(raw); got != want {
			t.Errorf("uncURL(%q) = %q, want %q", raw, got, want)
		}
	}
	for raw, want := range map[string]string{
		"search-ms:query=x&crumb=location:%5C%5Cfiles.evil.test%5Cs": "file://files.evil.test/s",
		"ms-word:ofe|u|https://files.evil.test/r.docx":               "https://files.evil.test/r.docx",
		"ms-msdt:/id PCWDiagnostic":                                  "",
	} {
		if got := handlerTarget(raw); got != want {
			t.Errorf("handlerTarget(%q) = %q, want %q", raw, got, want)
		}
	}
	if otherScheme("c:\\x") != "" || otherScheme("https://x") != "" || otherScheme("search-ms:x") != "search-ms" {
		t.Error("otherScheme")
	}
}

// TestInspectAttachments runs extract-mime and extract-urls over a message
// with one attachment of each inspected kind.
func TestInspectAttachments(t *testing.T) {
	att := func(name, ctype string, data []byte) string {
		return "--b\r\nContent-Type: " + ctype + "; name=\"" + name + "\"\r\nContent-Disposition: attachment; filename=\"" + name +
			"\"\r\nContent-Transfer-Encoding: base64\r\n\r\n" + base64.StdEncoding.EncodeToString(data) + "\r\n"
	}
	pdf := "%PDF-1.7\n1 0 obj\n<< /A << /S /URI /URI (https://pdf.evil.test/x) >> >>\nendobj\n2 0 obj\n<< /Length 9 >>\nstream\nBT (Scan me) Tj ET\nendstream\nendobj\n%%EOF"
	raw := "From: a@evil.test\r\nSubject: x\r\nMIME-Version: 1.0\r\nContent-Type: multipart/mixed; boundary=\"b\"\r\n\r\n" +
		att("page.html", "text/html", []byte(`<p>Press Win+R</p><div style="display:none">then Ctrl+V</div><script>navigator.clipboard.writeText("x")</script>`)) +
		att("inv.zip", "application/zip", testZip(t, "inv.pdf.js", "x")) +
		att("doc.pdf", "application/pdf", []byte(pdf)) +
		"--b\r\nContent-Type: text/calendar; method=REQUEST\r\n\r\nBEGIN:VEVENT\r\nDESCRIPTION:Verify at https://cal.evil.test/a\r\n b\r\nEND:VEVENT\r\n" +
		"--b--\r\n"
	m := &core.Message{Raw: []byte(raw)}
	var arts []core.Artifact
	for _, p := range []core.Plugin{NewMIME(Limits{}), NewURLs(Limits{})} {
		d, err := p.Process(context.Background(), m)
		if err != nil {
			t.Fatal(err)
		}
		arts = append(arts, d.Artifacts...)
	}
	find := func(typ core.ArtifactType, loc, value string) *core.Artifact {
		for i, a := range arts {
			if a.Type == typ && (loc == "" || a.Location == loc) && (value == "" || a.Value == value) {
				return &arts[i]
			}
		}
		return nil
	}
	if a := find(core.ArtifactAttachment, "", "page.html"); a == nil || a.Attrs["js_clipboard"] != "1" || a.Attrs["scripts"] != "1" {
		t.Errorf("html attachment %+v", a)
	}
	if a := find(core.ArtifactText, "attachment:page.html", ""); a == nil || !strings.Contains(a.Value, "Win+R") || !strings.Contains(a.Attrs["hidden_text"], "Ctrl+V") {
		t.Errorf("html text %+v", a)
	}
	if a := find(core.ArtifactAttachment, "", "inv.pdf.js"); a == nil || a.Attrs["archive"] != "inv.zip" {
		t.Errorf("zip member %+v", a)
	}
	if a := find(core.ArtifactAttachment, "", "doc.pdf"); a == nil || a.Attrs["pdf_links"] != "1" {
		t.Errorf("pdf attachment %+v", a)
	}
	if a := find(core.ArtifactURL, "attachment:doc.pdf", "https://pdf.evil.test/x"); a == nil || a.Attrs["source"] != "pdf-link" {
		t.Errorf("pdf link %+v", a)
	}
	if a := find(core.ArtifactText, "attachment:doc.pdf", ""); a == nil || a.Value != "Scan me" {
		t.Errorf("pdf text %+v", a)
	}
	if a := find(core.ArtifactURL, "", "https://cal.evil.test/ab"); a == nil {
		t.Errorf("folded ICS link not found: %+v", arts)
	}
	if a := find(core.ArtifactText, "", ""); a == nil {
		t.Error("no text")
	}
}

func FuzzAnalyzeActive(f *testing.F) {
	f.Add(`<script>var b=new Blob([atob("QUJD")]);URL.createObjectURL(b)</script>`)
	f.Add(`<svg onload="location='x'"><meta http-equiv=refresh content="0;url=y"><a href="data:x,1" download>`)
	f.Add(`&#86;&#x41;<script>w["a"+"b"]+"\x41\u0042"</script>`)
	f.Fuzz(func(t *testing.T, src string) {
		attrs := map[string]string{}
		analyzeActive(src).attrs(attrs)
		for k, v := range attrs {
			if len(v) > 600 || !utf8Valid(v) {
				t.Fatalf("attr %s = %q", k, v)
			}
		}
	})
}

func FuzzScanPDF(f *testing.F) {
	f.Add([]byte("%PDF-1.7\n1 0 obj\n<< /URI (https://a.test) /JS (x) >>\nendobj\n2 0 obj\n<< /Filter /FlateDecode >>\nstream\nxyz\nendstream\n"))
	f.Add([]byte("1 0 obj << /Subtype /Image /Width 2 /Height 2 /BitsPerComponent 8 /ColorSpace /DeviceGray /Filter /FlateDecode >>\nstream\n" + flate("\x00\xff\xff\x00") + "\nendstream"))
	f.Add([]byte("(a\\(b) Tj [(c)] TJ /URI <6869> /URI ((nested))"))
	f.Fuzz(func(t *testing.T, data []byte) {
		info := scanPDF(data, 1<<16, 1<<16)
		if len(info.URIs) > pdfMaxURIs || len(info.Text) > pdfMaxText || len(info.Images)+len(info.JPEGs) > pdfMaxImages {
			t.Fatalf("limits: %d %d %d", len(info.URIs), len(info.Text), len(info.Images))
		}
		for _, u := range info.URIs {
			if len(u) > maxURLLen {
				t.Fatalf("URI of %d bytes", len(u))
			}
		}
	})
}

func FuzzICSText(f *testing.F) {
	f.Add("BEGIN:VEVENT\r\nDESCRIPTION:a\\nb\r\n c\r\nEND:VEVENT")
	f.Fuzz(func(t *testing.T, src string) {
		if got := icsText(src, 512); len(got) > 512 {
			t.Fatalf("%d bytes", len(got))
		}
	})
}

func FuzzListZip(f *testing.F) {
	f.Add(testZip(f, "a.js", "x", "b/c.lnk", "L\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, data []byte) {
		m, _ := listZip(data, "f.zip")
		if len(m) > maxZipMembers {
			t.Fatalf("%d members", len(m))
		}
		for _, x := range m {
			if len(x.Head) > zipHeadBytes {
				t.Fatalf("head of %d bytes", len(x.Head))
			}
		}
	})
}

func FuzzSchemes(f *testing.F) {
	f.Add(`\\h@SSL\a\b`)
	f.Add("search-ms:crumb=location:%5C%5Cx")
	f.Fuzz(func(t *testing.T, s string) {
		_ = uncURL(s)
		_ = handlerTarget(s)
		_ = otherScheme(strings.ToLower(s))
		_, _, _ = classifyLink(s, nil)
	})
}

func utf8Valid(s string) bool { return strings.ToValidUTF8(s, "") == s }
