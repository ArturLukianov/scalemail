package ioc

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"scalemail/internal/core"
	"scalemail/internal/feeds"
	"scalemail/internal/plugins"
)

const labList = `# indicators for the test
http://login.evil.test/account/verify
evil.test
user-page.github.io
https://other-user.github.io/phish.html
198.51.100.7
sha256:3f2a0d1c9b8e7f6a5d4c3b2a19081726354453627180918a7b6c5d4e3f2a1b0c
`

func newPlugin(t *testing.T) *Plugin {
	t.Helper()
	dir := t.TempDir()
	path := filepath.Join(dir, "lab.txt")
	if err := os.WriteFile(path, []byte(labList), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := New(Settings{Feeds: []feeds.FeedConfig{{Name: "lab", Type: "plainlist", Path: path, Threat: "lab-test"}}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { p.Close() })
	return p
}

type want struct {
	rule string
	ids  string
	in   string // substring of the evidence
}

func TestProcess(t *testing.T) {
	p := newPlugin(t)
	tests := []struct {
		name      string
		artifacts []core.Artifact
		want      []want
	}{
		{"exact URL is not counted again by its host in the same feed", []core.Artifact{
			{ID: "a1", Type: core.ArtifactDomain, Value: "login.evil.test", Location: "url:a2"},
			{ID: "a2", Type: core.ArtifactURL, Value: "HTTP://Login.Evil.Test/account/verify#x"},
		}, []want{
			{RuleURL, "a2", `lists url "http://login.evil.test/account/verify"`},
		}},
		{"domain of an unlisted URL", []core.Artifact{
			{ID: "a1", Type: core.ArtifactURL, Value: "http://login.evil.test/other"},
			{ID: "a2", Type: core.ArtifactDomain, Value: "login.evil.test", Location: "url:a1"},
		}, []want{
			{RuleDomain, "a1,a2", `subdomain of the listed domain`},
		}},
		{"other URL on a listed domain", []core.Artifact{
			{ID: "a1", Type: core.ArtifactURL, Value: "https://cdn.evil.test/x.zip"},
		}, []want{{RuleDomain, "a1", `lists domain "evil.test"`}}},
		{"normalized value is used", []core.Artifact{
			{ID: "a1", Type: core.ArtifactDomain, Value: "EVIL.TEST.", Normalized: "evil.test"},
		}, []want{{RuleDomain, "a1", `matched domain "evil.test"`}}},
		{"one finding for many artifacts", []core.Artifact{
			{ID: "a1", Type: core.ArtifactDomain, Value: "evil.test", Location: "header.From"},
			{ID: "a2", Type: core.ArtifactEmail, Value: "mallory@evil.test"},
			{ID: "a3", Type: core.ArtifactDomain, Value: "evil.test", Location: "url:a4"},
		}, []want{{RuleDomain, "a1,a2,a3", "threat lab-test"}}},
		{"page on shared hosting matches, neighbours do not", []core.Artifact{
			{ID: "a1", Type: core.ArtifactURL, Value: "https://user-page.github.io/login"},
			{ID: "a2", Type: core.ArtifactURL, Value: "https://innocent.github.io/"},
			{ID: "a3", Type: core.ArtifactURL, Value: "https://other-user.github.io/index.html"},
			{ID: "a4", Type: core.ArtifactURL, Value: "https://other-user.github.io/phish.html"},
		}, []want{
			{RuleDomain, "a1", `lists domain "user-page.github.io"`},
			{RuleURL, "a4", `phish.html`},
		}},
		{"IP artifact and URL with IP host", []core.Artifact{
			{ID: "a1", Type: core.ArtifactIP, Value: "198.51.100.7", Location: "header.Received"},
			{ID: "a2", Type: core.ArtifactURL, Value: "http://198.51.100.7:8080/a"},
		}, []want{{RuleIP, "a2,a1", `lists ip "198.51.100.7"`}}}, // URLs are checked first
		{"hash artifact and attachment attribute", []core.Artifact{
			{ID: "a1", Type: core.ArtifactAttachment, Value: "invoice.exe", Attrs: map[string]string{"sha256": "3F2A0D1C9B8E7F6A5D4C3B2A19081726354453627180918A7B6C5D4E3F2A1B0C"}},
			{ID: "a2", Type: core.ArtifactHash, Value: "sha256:3f2a0d1c9b8e7f6a5d4c3b2a19081726354453627180918a7b6c5d4e3f2a1b0c"},
		}, []want{{RuleHash, "a1,a2", `lists sha256`}}},
		{"clean message", []core.Artifact{
			{ID: "a1", Type: core.ArtifactURL, Value: "https://partner.test/"},
			{ID: "a2", Type: core.ArtifactDomain, Value: "notevil.test"},
			{ID: "a3", Type: core.ArtifactDomain, Value: "test"},
			{ID: "a4", Type: core.ArtifactText, Value: "see http://login.evil.test/account/verify"},
			{ID: "a5", Type: core.ArtifactURL, Value: "not a url"},
		}, nil},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &core.Message{Artifacts: tt.artifacts}
			d, err := p.Process(context.Background(), m)
			if err != nil {
				t.Fatal(err)
			}
			if len(d.Findings) != len(tt.want) {
				t.Fatalf("got %d findings, want %d: %+v", len(d.Findings), len(tt.want), d.Findings)
			}
			for i, w := range tt.want {
				f := d.Findings[i]
				if f.RuleID != w.rule || strings.Join(f.ArtifactIDs, ",") != w.ids || !strings.Contains(f.Evidence, w.in) {
					t.Errorf("finding %d = %s %v %q; want %s %s containing %q", i, f.RuleID, f.ArtifactIDs, f.Evidence, w.rule, w.ids, w.in)
				}
				if f.Severity != core.SeverityCritical || f.EffectiveScore() != 5 {
					t.Errorf("finding %d severity %v", i, f.Severity)
				}
				if !strings.Contains(f.Evidence, "feed lab") || !strings.Contains(f.Title, "lab") || strings.ContainsAny(f.Title+f.Evidence, "\r\n") {
					t.Errorf("finding %d title %q evidence %q", i, f.Title, f.Evidence)
				}
			}
		})
	}
}

func TestProcessDoesNotModifyMessage(t *testing.T) {
	p := newPlugin(t)
	m := &core.Message{Artifacts: []core.Artifact{{ID: "a1", Type: core.ArtifactURL, Value: "HTTP://EVIL.TEST/"}}}
	if _, err := p.Process(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	if m.Artifacts[0].Value != "HTTP://EVIL.TEST/" || m.Artifacts[0].Normalized != "" || len(m.Findings) != 0 {
		t.Error("message modified")
	}
}

func TestMatchesCountedAndBounded(t *testing.T) {
	p := newPlugin(t)
	var arts []core.Artifact
	for i := 0; i < 3000; i++ {
		arts = append(arts, core.Artifact{ID: "x", Type: core.ArtifactDomain, Value: "s" + strings.Repeat("a", i%50) + ".evil.test"})
	}
	d, err := p.Process(context.Background(), &core.Message{Artifacts: arts})
	if err != nil {
		t.Fatal(err)
	}
	if len(d.Findings) != 1 || d.Metrics["matches"] != 1 || d.Metrics["indicators"] != 6 {
		t.Fatalf("findings %d, metrics %v", len(d.Findings), d.Metrics)
	}
	st := p.FeedStates()
	if len(st) != 1 || st[0].Matches != 1 || st[0].Indicators != 6 {
		t.Errorf("state = %+v", st)
	}
}

func TestProcessHonoursContext(t *testing.T) {
	p := newPlugin(t)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	arts := make([]core.Artifact, 200)
	for i := range arts {
		arts[i] = core.Artifact{Type: core.ArtifactDomain, Value: "a.example"}
	}
	if _, err := p.Process(ctx, &core.Message{Artifacts: arts}); err == nil {
		t.Error("cancelled context ignored")
	}
}

func TestRegisteredFactory(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "lab.txt")
	os.WriteFile(list, []byte("evil.test\n"), 0o600)
	src := `
cache_dir: ` + filepath.Join(dir, "cache") + `
refresh: 2h
feeds:
  - urlhaus
  - name: lab
    type: plainlist
    path: ` + list + `
    refresh: 1m
`
	var node yaml.Node
	if err := yaml.Unmarshal([]byte(src), &node); err != nil {
		t.Fatal(err)
	}
	t.Setenv("URLHAUS_AUTH_KEY", "")
	t.Setenv("ABUSECH_AUTH_KEY", "")
	cp, err := plugins.New("ioc", func(into any) error { return node.Content[0].Decode(into) })
	if err != nil {
		t.Fatal(err)
	}
	defer cp.(io.Closer).Close()
	sp, ok := cp.(feeds.StateProvider)
	if !ok {
		t.Fatal("plugin does not expose feed state")
	}
	st := sp.FeedStates()
	if len(st) != 2 || st[0].Name != "urlhaus" || !st[0].Disabled || st[1].Name != "lab" || st[1].Indicators != 1 {
		t.Fatalf("states = %+v", st)
	}
	d, err := cp.Process(context.Background(), &core.Message{Artifacts: []core.Artifact{{ID: "a1", Type: core.ArtifactDomain, Value: "www.evil.test"}}})
	if err != nil || len(d.Findings) != 1 {
		t.Fatalf("findings %v, err %v", d.Findings, err)
	}
	info := cp.Info()
	if info.Name != "ioc" || len(info.Rules) != 4 {
		t.Errorf("info = %+v", info)
	}
}
