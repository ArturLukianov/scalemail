package extract

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"unicode/utf8"

	"scalemail/internal/core"
)

func addFixtures(f *testing.F) {
	files, _ := filepath.Glob("testdata/*.eml")
	for _, name := range files {
		raw, err := os.ReadFile(name)
		if err != nil {
			f.Fatal(err)
		}
		f.Add(raw)
	}
	f.Add(nested(20))
	f.Add([]byte("Content-Type: multipart/mixed; boundary=x\r\n\r\n--x\r\nContent-Type: message/rfc822\r\n\r\n--x--"))
}

// checkDelta asserts the invariants every extractor result must satisfy,
// whatever the input.
func checkDelta(t *testing.T, d core.Delta, lim Limits) {
	counts := map[core.ArtifactType]int{}
	for _, a := range d.Artifacts {
		counts[a.Type]++
		if a.ID != "" || a.Source != "" {
			t.Fatalf("plugin set pipeline fields: %+v", a)
		}
		if !utf8.ValidString(a.Value) || !utf8.ValidString(a.Location) {
			t.Fatalf("invalid UTF-8 in %+v", a)
		}
		for k, v := range a.Attrs {
			if !utf8.ValidString(v) {
				t.Fatalf("invalid UTF-8 in attr %s of %+v", k, a)
			}
		}
		if a.Type == core.ArtifactText && len(a.Value) > lim.MaxTextBytes {
			t.Fatalf("text artifact of %d bytes", len(a.Value))
		}
	}
	for typ, n := range counts {
		if n > lim.MaxArtifactsPerType {
			t.Fatalf("%d %s artifacts", n, typ)
		}
	}
	for _, f := range d.Findings {
		if f.EffectiveScore() != 0 {
			t.Fatalf("scoring finding %+v", f)
		}
	}
}

func fuzzPlugin(f *testing.F, p core.Plugin, lim Limits) {
	addFixtures(f)
	f.Fuzz(func(t *testing.T, raw []byte) {
		d, err := p.Process(context.Background(), &core.Message{Raw: raw, Envelope: core.Envelope{MailFrom: string(raw[:min(len(raw), 40)])}})
		if err != nil {
			t.Fatal(err)
		}
		checkDelta(t, d, lim)
	})
}

// Small limits make the fuzzer reach the limit paths quickly.
var fuzzLimits = Limits{MaxDepth: 4, MaxParts: 30, MaxArtifactsPerType: 20, MaxTextBytes: 4096,
	MaxHTMLBytes: 16384, MaxAttachmentBytes: 4096, MaxHeaderBytes: 4096, MaxImageBytes: 65536, MaxImagePixels: 65536}.withDefaults()

func FuzzExtractMIME(f *testing.F) { fuzzPlugin(f, NewMIME(fuzzLimits), fuzzLimits) }
func FuzzExtractURLs(f *testing.F) { fuzzPlugin(f, NewURLs(fuzzLimits), fuzzLimits) }
func FuzzExtractQR(f *testing.F)   { fuzzPlugin(f, NewQR(fuzzLimits), fuzzLimits) }

func FuzzAnalyzeHTML(f *testing.F) {
	f.Add(`<a href="https://a.test/">x</a><div style="display:none">h</div>`)
	f.Add(`<html><head><base href="//b.test/"></head><body><form action=x><input type=password>`)
	f.Fuzz(func(t *testing.T, src string) {
		res := analyzeHTML(src, 1024)
		if len(res.Text) > 1024 || len(res.Hidden) > maxHiddenText || len(res.Links) > maxLinks {
			t.Fatalf("limits exceeded: %d %d %d", len(res.Text), len(res.Hidden), len(res.Links))
		}
		c := &urlCollector{em: newEmitter(50), hosts: map[string]bool{}}
		c.html(src, "body.html", fuzzLimits)
		checkDelta(t, core.Delta{Artifacts: c.em.out}, fuzzLimits)
	})
}

func FuzzScanText(f *testing.F) {
	f.Add("see hxxps://evil[.]test/x and a@b.test, www.c.test/(x)")
	f.Add("http://[::1]:80/ http://3232235777/ mailto:x@y.test?z")
	f.Fuzz(func(t *testing.T, s string) {
		res := scanText(s, 50)
		if len(res.URLs)+len(res.Emails)+len(res.Domains) > 50 {
			t.Fatal("too many items")
		}
		c := &urlCollector{em: newEmitter(50), hosts: map[string]bool{}}
		c.text(s, "body.plain", 50)
		checkDelta(t, core.Delta{Artifacts: c.em.out}, fuzzLimits)
	})
}
