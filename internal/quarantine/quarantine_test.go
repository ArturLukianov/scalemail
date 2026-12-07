package quarantine

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"scalemail/internal/core"
	"scalemail/internal/quarantine/quarantinetest"
	"scalemail/internal/store"
)

const testRaw = "From: a@partner.test\r\nTo: alice@corp.test\r\nSubject: held\r\n\r\nline one\r\n.dot line\r\n"

func setup(t *testing.T) (*Q, *store.DB, *quarantinetest.Server) {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(context.Background(), "sqlite", filepath.Join(dir, "db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	smtpd := quarantinetest.Start(t)
	q, err := New(Options{Dir: filepath.Join(dir, "q"), Reinject: smtpd.Addr, Store: db, SMTPTimeout: 5 * time.Second})
	if err != nil {
		t.Fatal(err)
	}
	return q, db, smtpd
}

func hold(t *testing.T, q *Q, id string, rcpt ...string) *core.Message {
	t.Helper()
	if len(rcpt) == 0 {
		rcpt = []string{"alice@corp.test", "bob@corp.test"}
	}
	m := &core.Message{ID: id, ReceivedAt: time.Now(), Raw: []byte(testRaw),
		Envelope: core.Envelope{MailFrom: "a@partner.test", RcptTo: rcpt}}
	if err := q.Hold(context.Background(), m); err != nil {
		t.Fatal(err)
	}
	return m
}

func state(t *testing.T, db *store.DB, id string) string {
	t.Helper()
	e, err := db.GetQuarantine(context.Background(), id)
	if err != nil {
		t.Fatal(err)
	}
	return e.State
}

func TestHoldWritesPrivateFile(t *testing.T) {
	q, db, _ := setup(t)
	hold(t, q, "01JABCDEF")
	p := filepath.Join(q.opts.Dir, "01JABCDEF.eml")
	st, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Errorf("mode %v, want 0600", st.Mode().Perm())
	}
	if got, _ := os.ReadFile(p); string(got) != testRaw {
		t.Errorf("content %q", got)
	}
	entries, _ := os.ReadDir(q.opts.Dir)
	if len(entries) != 1 {
		t.Errorf("temporary files left: %v", entries)
	}
	if s := state(t, db, "01JABCDEF"); s != store.StateHeld {
		t.Errorf("state %s", s)
	}

	for _, id := range []string{"../escape", "a/b", "", ".hidden", "x.eml"} {
		err := q.Hold(context.Background(), &core.Message{ID: id, Raw: []byte("x")})
		if !errors.Is(err, ErrBadID) {
			t.Errorf("Hold(%q) = %v, want ErrBadID", id, err)
		}
	}
}

func TestRelease(t *testing.T) {
	q, db, smtpd := setup(t)
	ctx := context.Background()
	hold(t, q, "m1")

	if err := q.Release(ctx, "m1"); err != nil {
		t.Fatal(err)
	}
	ds := smtpd.Deliveries()
	if len(ds) != 1 {
		t.Fatalf("%d deliveries", len(ds))
	}
	d := ds[0]
	if d.From != "a@partner.test" || strings.Join(d.To, ",") != "alice@corp.test,bob@corp.test" {
		t.Errorf("envelope %s -> %v", d.From, d.To)
	}
	if string(d.Data) != testRaw {
		t.Errorf("data %q", d.Data)
	}
	if s := state(t, db, "m1"); s != store.StateReleased {
		t.Errorf("state %s", s)
	}
	// Idempotent: no second delivery.
	if err := q.Release(ctx, "m1"); err != nil {
		t.Errorf("second release: %v", err)
	}
	if n := len(smtpd.Deliveries()); n != 1 {
		t.Errorf("%d deliveries after second release", n)
	}
	// The raw message stays available after release until deleted.
	rc, _, err := q.Open(ctx, "m1")
	if err != nil {
		t.Fatal(err)
	}
	rc.Close()

	if err := q.Release(ctx, "unknown"); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	if err := q.Release(ctx, "../x"); !errors.Is(err, ErrNotFound) {
		t.Errorf("bad id: %v", err)
	}
}

func TestReleaseFailureKeepsHeld(t *testing.T) {
	q, db, smtpd := setup(t)
	ctx := context.Background()
	smtpd.RejectRcpt = "bob@corp.test"
	hold(t, q, "m1")
	err := q.Release(ctx, "m1")
	if !errors.Is(err, ErrDelivery) {
		t.Fatalf("got %v, want ErrDelivery", err)
	}
	if n := len(smtpd.Deliveries()); n != 0 {
		t.Errorf("partial delivery: %d", n)
	}
	e, _ := db.GetQuarantine(ctx, "m1")
	if e.State != store.StateHeld || !strings.Contains(e.LastError, "bob@corp.test") {
		t.Errorf("entry %+v", e)
	}

	q.opts.Reinject = "127.0.0.1:1"
	if err := q.Release(ctx, "m1"); !errors.Is(err, ErrDelivery) {
		t.Errorf("unreachable: %v", err)
	}
}

func TestConcurrentClicks(t *testing.T) {
	q, db, smtpd := setup(t)
	smtpd.Delay = 50 * time.Millisecond
	hold(t, q, "m1")
	hold(t, q, "m2")

	var wg sync.WaitGroup
	errs := make(chan error, 20)
	for range 5 {
		wg.Add(2)
		go func() { defer wg.Done(); errs <- q.Release(context.Background(), "m1") }()
		go func() { defer wg.Done(); errs <- q.Delete(context.Background(), "m2") }()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("click: %v", err)
		}
	}
	if n := len(smtpd.Deliveries()); n != 1 {
		t.Errorf("%d deliveries, want 1", n)
	}
	if s := state(t, db, "m2"); s != store.StateDeleted {
		t.Errorf("m2 %s", s)
	}

	// Release racing delete on one message: exactly one of them wins the
	// state, and a delivery happens only if release won.
	hold(t, q, "m3")
	wg.Add(2)
	var relErr, delErr error
	go func() { defer wg.Done(); relErr = q.Release(context.Background(), "m3") }()
	go func() { defer wg.Done(); delErr = q.Delete(context.Background(), "m3") }()
	wg.Wait()
	if delErr != nil {
		t.Errorf("delete: %v", delErr)
	}
	switch {
	case relErr == nil && len(smtpd.Deliveries()) == 2: // release first, then delete
	case errors.Is(relErr, ErrConflict) && len(smtpd.Deliveries()) == 1: // delete first
	default:
		t.Errorf("release %v with %d deliveries", relErr, len(smtpd.Deliveries()))
	}
}

func TestDelete(t *testing.T) {
	q, db, smtpd := setup(t)
	ctx := context.Background()
	hold(t, q, "m1")
	if err := q.Delete(ctx, "m1"); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(q.opts.Dir, "m1.eml")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("file kept: %v", err)
	}
	if s := state(t, db, "m1"); s != store.StateDeleted {
		t.Errorf("state %s", s)
	}
	if err := q.Delete(ctx, "m1"); err != nil {
		t.Errorf("second delete: %v", err)
	}
	if err := q.Release(ctx, "m1"); !errors.Is(err, ErrConflict) {
		t.Errorf("release after delete: %v", err)
	}
	if _, _, err := q.Open(ctx, "m1"); !errors.Is(err, ErrNotFound) {
		t.Errorf("open after delete: %v", err)
	}
	if err := q.Delete(ctx, "never"); !errors.Is(err, ErrNotFound) {
		t.Errorf("delete unknown: %v", err)
	}
	if len(smtpd.Deliveries()) != 0 {
		t.Error("delete delivered")
	}
}

func TestOpen(t *testing.T) {
	q, _, _ := setup(t)
	hold(t, q, "m1")
	rc, size, err := q.Open(context.Background(), "m1")
	if err != nil {
		t.Fatal(err)
	}
	defer rc.Close()
	data, _ := io.ReadAll(rc)
	if !bytes.Equal(data, []byte(testRaw)) || size != int64(len(testRaw)) {
		t.Errorf("open: %d %q", size, data)
	}
}

func TestPurge(t *testing.T) {
	q, db, _ := setup(t)
	ctx := context.Background()
	old := time.Now().Add(-40 * 24 * time.Hour)
	m := &core.Message{ID: "old", ReceivedAt: old, Raw: []byte(testRaw), Envelope: core.Envelope{RcptTo: []string{"a@b"}}}
	if err := q.Hold(ctx, m); err != nil {
		t.Fatal(err)
	}
	if err := db.Record(ctx, &core.Result{Message: m, Verdict: core.Verdict{Disposition: core.Quarantine}}); err != nil {
		t.Fatal(err)
	}
	hold(t, q, "new")

	if err := q.Purge(ctx, 30*24*time.Hour); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(q.opts.Dir, "old.eml")); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("old file kept")
	}
	if _, err := db.GetQuarantine(ctx, "old"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("old entry kept: %v", err)
	}
	if _, err := db.GetMessage(ctx, "old"); !errors.Is(err, store.ErrNotFound) {
		t.Errorf("old record kept: %v", err)
	}
	if s := state(t, db, "new"); s != store.StateHeld {
		t.Errorf("new: %s", s)
	}
}
