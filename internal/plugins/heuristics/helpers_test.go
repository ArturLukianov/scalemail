package heuristics

import (
	"context"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"scalemail/internal/core"
	"scalemail/internal/plugins/extract"
	"scalemail/internal/plugins/normalize"
)

// labSettings mirror the heuristics entry of lab/gateway.yaml;
// TestLabConfig checks that they agree.
func labSettings() Settings {
	s := DefaultSettings()
	s.ProtectedDomains = []string{"corp.test"}
	s.ProtectedNames = []string{"Alice Lab", "Bob Lab"}
	return s
}

// prepare runs the real extractors and the normalizer over raw, applying
// their deltas the way the pipeline does (IDs assigned in order, an
// artifact with a known ID replaces that artifact).
func prepare(t testing.TB, raw string) *core.Message {
	t.Helper()
	raw = strings.ReplaceAll(strings.ReplaceAll(raw, "\r\n", "\n"), "\n", "\r\n")
	m := &core.Message{
		ID:        "test",
		Raw:       []byte(raw),
		Direction: core.Inbound,
		Envelope:  core.Envelope{ClientIP: "203.0.113.9", MailFrom: "<bounce@sender.test>"},
	}
	for _, p := range []core.Plugin{extract.NewMIME(extract.Limits{}), extract.NewURLs(extract.Limits{}),
		extract.NewQR(extract.Limits{}), normalize.IDN{}} {
		d, err := p.Process(context.Background(), m)
		if err != nil {
			t.Fatalf("%s: %v", p.Info().Name, err)
		}
		apply(m, d)
	}
	return m
}

func apply(m *core.Message, d core.Delta) {
	for _, a := range d.Artifacts {
		if a.ID != "" {
			for i := range m.Artifacts {
				if m.Artifacts[i].ID == a.ID {
					m.Artifacts[i] = a
				}
			}
			continue
		}
		a.ID = fmt.Sprintf("a%d", len(m.Artifacts)+1)
		m.Artifacts = append(m.Artifacts, a)
	}
	m.Findings = append(m.Findings, d.Findings...)
	for _, f := range d.Findings {
		m.Score += f.EffectiveScore()
	}
}

// analyze returns the heuristics findings by rule ID and their total.
func analyze(t testing.TB, p *Plugin, m *core.Message) (map[string]core.Finding, int) {
	t.Helper()
	d, err := p.Process(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]core.Finding{}
	total := 0
	for _, f := range d.Findings {
		if _, dup := got[f.RuleID]; dup {
			t.Errorf("rule %s fired twice", f.RuleID)
		}
		got[f.RuleID] = f
		total += f.EffectiveScore()
	}
	return got, total
}

func newLab(t testing.TB) *Plugin {
	t.Helper()
	p, err := New(labSettings())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func loadEML(t testing.TB, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// plain builds a text/plain message from a header block and a body.
func plain(headers, body string) string {
	return withDefaults(headers) + "Content-Type: text/plain; charset=utf-8\n\n" + body + "\n"
}

// htmlMsg builds a text/html message.
func htmlMsg(headers, body string) string {
	return withDefaults(headers) + "MIME-Version: 1.0\nContent-Type: text/html; charset=utf-8\n\n<html><body>" + body + "</body></html>\n"
}

// withAttachment builds a message with a short text and one attachment.
func withAttachment(headers, name, ctype string, content []byte) string {
	return withDefaults(headers) + `MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b1"

--b1
Content-Type: text/plain; charset=utf-8

Please find the file attached.
--b1
Content-Type: ` + ctype + `; name="` + name + `"
Content-Disposition: attachment; filename="` + name + `"
Content-Transfer-Encoding: base64

` + wrap(base64.StdEncoding.EncodeToString(content)) + `
--b1--
`
}

func wrap(s string) string {
	var b strings.Builder
	for len(s) > 76 {
		b.WriteString(s[:76])
		b.WriteByte('\n')
		s = s[76:]
	}
	b.WriteString(s)
	return b.String()
}

func withDefaults(headers string) string {
	var lines []string
	if h := strings.TrimSpace(headers); h != "" {
		lines = append(lines, h)
	}
	if !strings.Contains(headers, "From:") {
		lines = append(lines, "From: Carol <carol@partner.test>")
	}
	if !strings.Contains(headers, "Subject:") {
		lines = append(lines, "Subject: Hello")
	}
	lines = append(lines, "To: alice@corp.test", "Date: Mon, 7 Dec 2026 10:00:00 +0000", "Message-ID: <t@partner.test>")
	return strings.Join(lines, "\n") + "\n"
}
