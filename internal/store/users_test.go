package store

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestAuditRetentionAndPaging(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", filepath.Join(t.TempDir(), "db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	for i := 0; i < 250; i++ {
		user := "a"
		if i%2 == 1 {
			user = "b"
		}
		if err := s.AddAudit(ctx, &AuditEntry{UserName: user, Action: "login", Result: "success"}, 100); err != nil {
			t.Fatal(err)
		}
	}
	all, err := s.ListAudit(ctx, AuditFilter{Limit: 200})
	if err != nil {
		t.Fatal(err)
	}
	if len(all.Items) != 150 || all.Items[0].ID != 250 || all.Items[149].ID != 101 {
		t.Fatalf("kept %d entries, %d..%d", len(all.Items), all.Items[0].ID, all.Items[len(all.Items)-1].ID)
	}
	p1, _ := s.ListAudit(ctx, AuditFilter{User: "b", Limit: 50})
	p2, _ := s.ListAudit(ctx, AuditFilter{User: "b", Limit: 50, Cursor: p1.NextCursor})
	if len(p1.Items) != 50 || len(p2.Items) != 25 || p2.NextCursor != "" || p2.Items[0].ID >= p1.Items[49].ID {
		t.Errorf("paging: %d then %d, cursor %q", len(p1.Items), len(p2.Items), p2.NextCursor)
	}
	if _, err := s.ListAudit(ctx, AuditFilter{Cursor: "x"}); !errors.Is(err, ErrBadCursor) {
		t.Errorf("bad cursor: %v", err)
	}
}

func TestSessionsPurge(t *testing.T) {
	ctx := context.Background()
	s, err := Open(ctx, "sqlite", filepath.Join(t.TempDir(), "db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	u := &User{Name: "a", Role: AdminRole, PasswordHash: "x"}
	if err := s.CreateUser(ctx, u); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	for i, se := range []Session{
		{IDHash: "live", LastSeenAt: t0, ExpiresAt: t0.Add(time.Hour)},
		{IDHash: "idle", LastSeenAt: t0.Add(-3 * time.Hour), ExpiresAt: t0.Add(time.Hour)},
		{IDHash: "old", LastSeenAt: t0, ExpiresAt: t0.Add(-time.Minute)},
	} {
		se.UserID, se.CreatedAt = u.ID, t0
		if err := s.CreateSession(ctx, &se); err != nil {
			t.Fatal(i, err)
		}
	}
	n, err := s.PurgeSessions(ctx, t0, t0.Add(-2*time.Hour))
	if err != nil || n != 2 {
		t.Fatalf("purged %d: %v", n, err)
	}
	if _, _, err := s.GetSession(ctx, "live"); err != nil {
		t.Error("live session purged")
	}
	if err := s.DeleteUser(ctx, "a"); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("last admin deleted: %v", err)
	}
}
