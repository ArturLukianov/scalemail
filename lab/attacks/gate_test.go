package attacks

import (
	"testing"

	"scalemail/internal/config"
	"scalemail/internal/core"
	"scalemail/internal/pipeline"
)

// TestLLMGate pins the cases of the LLM gate in lab/gateway.yaml, and that
// the example configuration carries the same gate.
func TestLLMGate(t *testing.T) {
	when := llmWhen(t)

	ex, err := config.Load("../../deploy/gateway/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, pc := range ex.Plugins {
		if pc.Name == "llm" {
			found = true
			if pc.When != when {
				t.Errorf("the example gate differs from the lab gate:\n%s\n%s", pc.When, when)
			}
		}
	}
	if !found {
		t.Error("no llm entry in the example configuration")
	}

	type msg struct {
		score int
		dir   core.Direction
		ann   map[string]string
		arts  []core.ArtifactType
	}
	uncovered := map[string]string{"lang.covered": "false", "lang.guess": "", "lang.script": "arabic"}
	covered := map[string]string{"lang.covered": "true", "lang.guess": "ru", "lang.script": "cyrillic"}
	with := func(base map[string]string, k, v string) map[string]string {
		out := map[string]string{k: v}
		for bk, bv := range base {
			out[bk] = bv
		}
		return out
	}
	cases := []struct {
		name string
		m    msg
		want bool
	}{
		{"uncovered, link", msg{0, core.Inbound, uncovered, []core.ArtifactType{core.ArtifactURL}}, true},
		{"uncovered, QR", msg{0, core.Inbound, uncovered, []core.ArtifactType{core.ArtifactQR}}, true},
		{"uncovered, attachment", msg{0, core.Inbound, uncovered, []core.ArtifactType{core.ArtifactAttachment}}, true},
		{"uncovered, nothing to act on", msg{0, core.Inbound, uncovered, nil}, false},
		{"uncovered, trusted sender", msg{0, core.Inbound, with(uncovered, "trust.sender", "true"), []core.ArtifactType{core.ArtifactURL}}, false},
		{"uncovered, rejected anyway", msg{20, core.Inbound, uncovered, []core.ArtifactType{core.ArtifactURL}}, false},
		{"uncovered, outbound", msg{0, core.Outbound, uncovered, []core.ArtifactType{core.ArtifactURL}}, false},
		{"covered, score 0, link", msg{0, core.Inbound, covered, []core.ArtifactType{core.ArtifactURL}}, true},
		{"covered, score 0, nothing to act on", msg{0, core.Inbound, covered, nil}, false},
		{"covered, trusted sender, link", msg{0, core.Inbound, with(covered, "trust.sender", "true"), []core.ArtifactType{core.ArtifactURL}}, false},
		{"covered, score 3", msg{3, core.Inbound, covered, nil}, true},
		{"covered, account topic", msg{0, core.Inbound, with(covered, "topic.account", "reset"), nil}, true},
		{"unknown language (short text), link", msg{0, core.Inbound, map[string]string{}, []core.ArtifactType{core.ArtifactURL}}, true},
	}
	for _, c := range cases {
		m := &core.Message{Score: c.m.score, Direction: c.m.dir, Annotations: c.m.ann}
		for _, a := range c.m.arts {
			m.Artifacts = append(m.Artifacts, core.Artifact{Type: a, Value: "x"})
		}
		got, err := pipeline.EvalWhen(when, m)
		if err != nil {
			t.Fatal(err)
		}
		if got != c.want {
			t.Errorf("%s: gate %v, want %v", c.name, got, c.want)
		}
	}
}
