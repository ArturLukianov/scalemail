package extract

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"scalemail/internal/core"
)

func loadMessage(t testing.TB, name string) *core.Message {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatal(err)
	}
	return &core.Message{ID: name, Raw: raw, Envelope: core.Envelope{MailFrom: "<env@sender.test>", ClientIP: "203.0.113.9"}}
}

func run(t testing.TB, p core.Plugin, m *core.Message) core.Delta {
	t.Helper()
	d, err := p.Process(context.Background(), m)
	if err != nil {
		t.Fatalf("%s: %v", p.Info().Name, err)
	}
	return d
}

// find returns the artifacts matching type, value and location; empty
// value or location match anything.
func find(d core.Delta, typ core.ArtifactType, value, loc string) []core.Artifact {
	var out []core.Artifact
	for _, a := range d.Artifacts {
		if a.Type == typ && (value == "" || a.Value == value) && (loc == "" || a.Location == loc) {
			out = append(out, a)
		}
	}
	return out
}

func one(t *testing.T, d core.Delta, typ core.ArtifactType, value, loc string) core.Artifact {
	t.Helper()
	got := find(d, typ, value, loc)
	if len(got) != 1 {
		t.Fatalf("want one %s %q at %q, got %d\n%s", typ, value, loc, len(got), dump(d))
	}
	return got[0]
}

func none(t *testing.T, d core.Delta, typ core.ArtifactType, value, loc string) {
	t.Helper()
	if got := find(d, typ, value, loc); len(got) != 0 {
		t.Fatalf("want no %s %q at %q, got %v", typ, value, loc, got)
	}
}

func fired(d core.Delta, rule string) bool {
	for _, f := range d.Findings {
		if f.RuleID == rule {
			return true
		}
	}
	return false
}

func dump(d core.Delta) string {
	var b strings.Builder
	for _, a := range d.Artifacts {
		keys := make([]string, 0, len(a.Attrs))
		for k := range a.Attrs {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		var attrs []string
		for _, k := range keys {
			attrs = append(attrs, fmt.Sprintf("%s=%q", k, clip(a.Attrs[k], 60)))
		}
		fmt.Fprintf(&b, "  %-10s %-28s %q {%s}\n", a.Type, a.Location, clip(a.Value, 80), strings.Join(attrs, " "))
	}
	for _, f := range d.Findings {
		fmt.Fprintf(&b, "  finding %s: %s\n", f.RuleID, f.Evidence)
	}
	return b.String()
}

func TestDump(t *testing.T) {
	if os.Getenv("DUMP") == "" {
		t.Skip("set DUMP=1 to print what the plugins extract from each fixture")
	}
	files, _ := filepath.Glob("testdata/*.eml")
	for _, f := range files {
		for _, p := range []core.Plugin{NewMIME(Limits{}), NewURLs(Limits{}), NewQR(Limits{})} {
			d := run(t, p, loadMessage(t, filepath.Base(f)))
			t.Logf("%s / %s\n%s", filepath.Base(f), p.Info().Name, dump(d))
		}
	}
}
