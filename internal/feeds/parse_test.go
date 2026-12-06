package feeds

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func parseFixture(t *testing.T, typ, fixture string, c FeedConfig) *Builder {
	t.Helper()
	getenv = func(string) string { return "testkey123456" }
	t.Cleanup(func() { getenv = os.Getenv })
	c.Name, c.Type = typ, typ
	if c.URL == "" && c.Path == "" {
		c.Path = filepath.Join("testdata", fixture)
	}
	feed, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	f, err := os.Open(filepath.Join("testdata", fixture))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	st, _ := f.Stat()
	b, err := parseFile(f, st.Size(), 1<<20, feed, newAllowList(nil))
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestParseURLhaus(t *testing.T) {
	b := parseFixture(t, "urlhaus", "urlhaus_recent.csv", FeedConfig{})
	s := b.Set()
	if got := s.Count(KindURL); got != 5 || s.Len() != 5 {
		t.Fatalf("urls = %d, total %d, want 5", got, s.Len())
	}
	if b.Skipped != 1 {
		t.Errorf("skipped = %d, want 1 (the line that is not a URL)", b.Skipped)
	}
	meta, ok := s.Get(KindURL, "http://www.payload-host.example/bins/x86")
	if !ok {
		t.Fatal("URL with upper-case host and default port not canonicalized")
	}
	if meta.Threat != "malware_download" || meta.Malware != "elf,Mirai" {
		t.Errorf("meta = %+v", meta)
	}
	if d, _ := meta.FirstSeenDate(); !d.Equal(time.Date(2026, 12, 6, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("first seen = %v", d)
	}
	for _, u := range []string{"http://192.0.2.17:39621/i", "http://[2001:db8::7]:8080/a.sh", "https://user-page.github.io/dl/setup.exe"} {
		if _, ok := s.Get(KindURL, u); !ok {
			t.Errorf("%s missing", u)
		}
	}
}

func TestParseThreatFox(t *testing.T) {
	b := parseFixture(t, "threatfox", "threatfox_recent.csv", FeedConfig{})
	s := b.Set()
	want := map[Kind][]string{
		KindIP:     {"198.51.100.23", "2001:db8::66"},
		KindDomain: {"c2-panel.evil-infra.example"},
		KindURL:    {"http://drop.evil-infra.example/gate.php"},
		KindSHA256: {"3f2a0d1c9b8e7f6a5d4c3b2a19081726354453627180918a7b6c5d4e3f2a1b0c"},
	}
	total := 0
	for k, vs := range want {
		total += len(vs)
		for _, v := range vs {
			if _, ok := s.Get(k, v); !ok {
				t.Errorf("%s %s missing", k, v)
			}
		}
	}
	if s.Len() != total {
		t.Errorf("total = %d, want %d (md5 ignored, github.io dropped)", s.Len(), total)
	}
	if b.Skipped != 1 {
		t.Errorf("skipped = %d, want 1 (github.io)", b.Skipped)
	}
	m, _ := s.Get(KindIP, "198.51.100.23")
	if m.Threat != "botnet_cc" || m.Malware != "Cobalt Strike" {
		t.Errorf("meta = %+v", m)
	}
}

func TestParseOpenPhish(t *testing.T) {
	b := parseFixture(t, "openphish", "openphish_feed.txt", FeedConfig{})
	s := b.Set()
	if s.Count(KindURL) != 12 || s.Len() != 12 {
		t.Fatalf("urls = %d, total %d, want 12", s.Count(KindURL), s.Len())
	}
	m, ok := s.Get(KindURL, "http://www.477819.com/")
	if !ok || m.Threat != "phishing" {
		t.Errorf("got %+v %v", m, ok)
	}
	// No path in the feed: canonical form adds "/".
	if _, ok := s.Get(KindURL, "http://rivaldi-21.github.io/Gallery-With-Netflix-style"); !ok {
		t.Error("github.io URL missing: URLs on shared hosting must still match exactly")
	}
}

func TestErrorPageGivesNoIndicators(t *testing.T) {
	for _, typ := range []string{"urlhaus", "threatfox"} {
		b := parseFixture(t, typ, "abusech_410.txt", FeedConfig{})
		if b.Len() != 0 {
			t.Errorf("%s: %d indicators from an error page", typ, b.Len())
		}
	}
}

func TestCSVColumnsByName(t *testing.T) {
	tests := []struct {
		name, data string
	}{
		{"plain header row, reordered", "url,threat,dateadded\nhttp://a.example/x,malware_download,2026-01-02 03:04:05\n"},
		{"comment header, reordered", "# tags,url,threat\n\"t\",\"http://a.example/x\",\"malware_download\"\n"},
		{"no header, documented order", "\"1\",\"2026-01-02 03:04:05\",\"http://a.example/x\",\"online\",\"\",\"malware_download\",\"t\",\"\",\"r\"\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var got []Indicator
			if err := parseURLhaus(strings.NewReader(tt.data), func(in Indicator) { got = append(got, in) }); err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].Value != "http://a.example/x" || got[0].Threat != "malware_download" {
				t.Fatalf("got %+v", got)
			}
		})
	}
}

func TestPlainlist(t *testing.T) {
	data := `# lab list
; also a comment

http://login.evil.test/account
evil.test
0.0.0.0 hosts-style.example
hxxps://defanged[.]example/path
203.0.113.9
sha256:3F2A0D1C9B8E7F6A5D4C3B2A19081726354453627180918A7B6C5D4E3F2A1B0C
com
not_valid
`
	tests := []struct {
		name      string
		indicator string
		want      map[Kind][]string
	}{
		{"detect", "", map[Kind][]string{
			KindURL:    {"http://login.evil.test/account", "https://defanged.example/path"},
			KindDomain: {"evil.test", "hosts-style.example"},
			KindIP:     {"203.0.113.9"},
			KindSHA256: {"3f2a0d1c9b8e7f6a5d4c3b2a19081726354453627180918a7b6c5d4e3f2a1b0c"},
		}},
		{"forced domain", "domain", map[Kind][]string{
			KindDomain: {"evil.test", "hosts-style.example"},
			KindIP:     {"203.0.113.9"}, // an IP in a domain list is still an IP
		}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			p, err := newPlainParser(FeedConfig{Indicator: tt.indicator}, "listed")
			if err != nil {
				t.Fatal(err)
			}
			b := NewBuilder(newAllowList(nil))
			if err := p.parse(strings.NewReader(data), b.Add); err != nil {
				t.Fatal(err)
			}
			s := b.Set()
			n := 0
			for k, vs := range tt.want {
				n += len(vs)
				for _, v := range vs {
					if m, ok := s.Get(k, v); !ok || m.Threat != "listed" {
						t.Errorf("%s %s: %+v %v", k, v, m, ok)
					}
				}
			}
			if s.Len() != n {
				t.Errorf("total %d, want %d", s.Len(), n)
			}
		})
	}
	if _, err := newPlainParser(FeedConfig{Indicator: "md5"}, ""); err == nil {
		t.Error("unknown indicator kind accepted")
	}
}

func TestCanonURL(t *testing.T) {
	tests := []struct{ in, want string }{
		{"HTTP://Example.COM", "http://example.com/"},
		{"https://example.com:443/a?b=1#frag", "https://example.com/a?b=1"},
		{"http://example.com:8080/a", "http://example.com:8080/a"},
		{"http://bücher.example/x", "http://xn--bcher-kva.example/x"},
		{"http://example.com./x", "http://example.com/x"},
		{"http://[::ffff:192.0.2.1]/", "http://192.0.2.1/"},
	}
	for _, tt := range tests {
		got, _, ok := CanonURL(tt.in)
		if !ok || got != tt.want {
			t.Errorf("CanonURL(%q) = %q, %v; want %q", tt.in, got, ok, tt.want)
		}
	}
	for _, bad := range []string{"", "mailto:a@b.example", "/relative", "http://", "http://exa mple.com/"} {
		if got, _, ok := CanonURL(bad); ok {
			t.Errorf("CanonURL(%q) = %q, want failure", bad, got)
		}
	}
}

func FuzzParsers(f *testing.F) {
	for _, name := range []string{"urlhaus_recent.csv", "threatfox_recent.csv", "openphish_feed.txt"} {
		data, err := os.ReadFile(filepath.Join("testdata", name))
		if err != nil {
			f.Fatal(err)
		}
		f.Add(data)
	}
	p, _ := newPlainParser(FeedConfig{}, "x")
	f.Fuzz(func(t *testing.T, data []byte) {
		for _, parse := range []func(r *strings.Reader, add func(Indicator)) error{
			func(r *strings.Reader, add func(Indicator)) error { return parseURLhaus(r, add) },
			func(r *strings.Reader, add func(Indicator)) error { return parseThreatFox(r, add) },
			func(r *strings.Reader, add func(Indicator)) error { return p.parse(r, add) },
		} {
			b := NewBuilder(newAllowList(nil))
			_ = parse(strings.NewReader(string(data)), b.Add)
		}
	})
}
