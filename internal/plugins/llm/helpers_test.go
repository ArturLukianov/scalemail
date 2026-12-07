package llm

import (
	"io"
	"log/slog"
	"strconv"
	"strings"
	"testing"
	"time"

	"scalemail/internal/core"
)

// mail describes a hand-built message: the header and the artifacts the
// extractors (work package 2) would produce, following the conventions
// table in docs/architecture.md.
type mail struct {
	from, replyTo, subject string
	plain, html            []string    // text artifacts, one per body part
	links                  [][2]string // URL, visible link text
	attachments            [][2]string // file name, content type
	displayNames           []string    // email artifacts at header.From
	annotations            map[string]string
	findings               []core.Finding
}

func (m mail) message(id string) *core.Message {
	var raw strings.Builder
	if m.from != "" {
		raw.WriteString("From: " + m.from + "\r\n")
	}
	if m.replyTo != "" {
		raw.WriteString("Reply-To: " + m.replyTo + "\r\n")
	}
	raw.WriteString("To: alice@corp.test\r\nSubject: " + m.subject + "\r\nMIME-Version: 1.0\r\n\r\n")
	// The raw body is a marker: the model input must never include it.
	raw.WriteString("RAW-BODY-MARKER\r\n")
	msg := &core.Message{ID: id, Direction: core.Inbound, Raw: []byte(raw.String()), Annotations: m.annotations, Findings: m.findings}
	n := 0
	add := func(a core.Artifact) {
		n++
		a.ID = "a" + itoa(n)
		msg.Artifacts = append(msg.Artifacts, a)
	}
	for _, t := range m.plain {
		add(core.Artifact{Type: core.ArtifactText, Value: t, Location: "body.plain"})
	}
	for _, t := range m.html {
		add(core.Artifact{Type: core.ArtifactText, Value: t, Location: "body.html"})
	}
	for _, l := range m.links {
		loc := "body.plain"
		attrs := map[string]string{}
		if l[1] != "" {
			loc = "body.html"
			attrs["text"] = l[1]
		}
		add(core.Artifact{Type: core.ArtifactURL, Value: l[0], Location: loc, Attrs: attrs})
	}
	for _, a := range m.attachments {
		add(core.Artifact{Type: core.ArtifactAttachment, Value: a[0], Location: "attachment",
			Attrs: map[string]string{"content_type": a[1], "size": "1234"}})
	}
	for _, d := range m.displayNames {
		add(core.Artifact{Type: core.ArtifactEmail, Value: "x@evil.test", Location: "header.From",
			Attrs: map[string]string{"display_name": d}})
	}
	return msg
}

func itoa(n int) string { return strconv.Itoa(n) }

func quietLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func testConfig() Config {
	cfg := DefaultConfig()
	cfg.QueueTimeout = 2 * time.Second
	return cfg
}

func newTestPlugin(t *testing.T, cfg Config, backends ...Backend) *Plugin {
	t.Helper()
	p, err := newPlugin(cfg, backends, quietLog())
	if err != nil {
		t.Fatal(err)
	}
	return p
}

// gatewayScore is what the pipeline would add for this delta: effective
// scores summed, cut to max_score (lab/gateway.yaml sets 10 for llm).
func gatewayScore(d core.Delta, maxScore int) int {
	s := 0
	for _, f := range d.Findings {
		s += f.EffectiveScore()
	}
	if maxScore > 0 && s > maxScore {
		s = maxScore
	}
	return s
}

func hasRule(d core.Delta, rule string) bool {
	for _, f := range d.Findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}
