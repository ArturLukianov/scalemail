package attacks

import (
	"bytes"
	"context"
	"flag"
	"strings"
	"testing"

	"scalemail/internal/core"
)

var dump = flag.String("dump", "", "print artifacts and findings of the samples whose id starts so")

// TestDump is a development aid, skipped by default:
//
//	go test ./lab/attacks -run TestDump -v -dump hs-1
func TestDump(t *testing.T) {
	if *dump == "" {
		t.Skip("no -dump")
	}
	e, _ := staticEngine(t)
	for _, s := range All() {
		if !strings.HasPrefix(s.ID, *dump) {
			continue
		}
		crlf := bytes.ReplaceAll(s.Bytes(), []byte("\n"), []byte("\r\n"))
		m := &core.Message{Raw: crlf, Envelope: envelope(s)}
		r := e.Process(context.Background(), m)
		t.Logf("== %s: %s %d", s.ID, r.Verdict.Disposition, r.Verdict.Score)
		for _, a := range r.Message.Artifacts {
			v := a.Value
			if len(v) > 120 {
				v = v[:120] + "..."
			}
			t.Logf("  %s %s %q %v", a.Type, a.Location, v, a.Attrs)
		}
		for _, f := range r.Message.Findings {
			t.Logf("  ! %s %d %s: %s", f.RuleID, f.EffectiveScore(), f.Title, f.Evidence)
		}
	}
}
