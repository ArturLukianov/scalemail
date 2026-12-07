package store

import (
	"context"
	"testing"
	"time"

	"scalemail/internal/core"
)

// Monitor mode, trap mail and the archive path are stored, and the trap
// filter selects trap mail. The disposition stays the would-be one, so
// statistics count it like enforce mode.
func TestMonitoredTrapArchive(t *testing.T) {
	eachDB(t, func(t *testing.T, s *DB) {
		ctx := context.Background()
		now := time.Now()
		trap := testResult("m-trap", now, func(r *core.Result) {
			r.Verdict.Disposition = core.Reject
			r.Monitored = true
			r.ArchivePath = "2026/12/07/m-trap.eml"
			r.Message.Annotations = map[string]string{"trap": "true"}
		})
		plain := testResult("m-plain", now.Add(-time.Second))
		for _, r := range []*core.Result{trap, plain} {
			if err := s.Record(ctx, r); err != nil {
				t.Fatal(err)
			}
		}
		m, err := s.GetMessage(ctx, "m-trap")
		if err != nil {
			t.Fatal(err)
		}
		if !m.Monitored || !m.Trap || m.ArchivePath != "2026/12/07/m-trap.eml" || m.Disposition != "reject" {
			t.Errorf("stored %+v", m)
		}
		p, err := s.ListMessages(ctx, Filter{Trap: true})
		if err != nil {
			t.Fatal(err)
		}
		if len(p.Items) != 1 || p.Items[0].ID != "m-trap" {
			t.Errorf("trap filter gave %d items", len(p.Items))
		}
		o, err := s.Overview(ctx, now.Add(-time.Hour), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if o.ByDisposition["reject"] != 1 {
			t.Errorf("overview counts the would-be reject as %v", o.ByDisposition)
		}
	})
}
