package pipeline

import (
	"context"
	"sync/atomic"
	"testing"

	"scalemail/internal/core"
)

// TestOrgSnapshot: every plugin of one message sees the same context, even
// when it changes in between, and the next message sees the new one.
func TestOrgSnapshot(t *testing.T) {
	var cur atomic.Pointer[core.OrgContext]
	cur.Store(&core.OrgContext{Revision: "r1"})
	var seen []string
	note := func(m *core.Message) core.Delta {
		if m.Org == nil {
			seen = append(seen, "nil")
		} else {
			seen = append(seen, m.Org.Revision)
		}
		return core.Delta{}
	}
	first := &fake{fn: func(m *core.Message) core.Delta {
		d := note(m)
		cur.Store(&core.OrgContext{Revision: "r2"}) // edited while the message is in the pipeline
		return d
	}}
	e := mustEngine(t, entry("a", "cheap", first), entry("b", "network", &fake{fn: note}))
	e.SetOrgSource(cur.Load)

	r := e.Process(context.Background(), &core.Message{})
	if r.Message.Org == nil || r.Message.Org.Revision != "r1" {
		t.Errorf("message org %+v", r.Message.Org)
	}
	e.Process(context.Background(), &core.Message{})
	if want := []string{"r1", "r1", "r2", "r2"}; len(seen) != 4 || seen[0] != want[0] || seen[1] != want[1] || seen[2] != want[2] || seen[3] != want[3] {
		t.Errorf("plugins saw %v, want %v", seen, want)
	}

	plain := mustEngine(t, entry("b", "cheap", &fake{fn: note}))
	seen = nil
	plain.Process(context.Background(), &core.Message{})
	if seen[0] != "nil" {
		t.Errorf("without a source the context is %v", seen)
	}
}
