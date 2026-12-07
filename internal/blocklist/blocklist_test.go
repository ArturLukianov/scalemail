package blocklist

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scalemail/internal/core"
	"scalemail/internal/store"
)

func TestParseValue(t *testing.T) {
	tests := []struct {
		kind, in       string
		wantKind, want string
		err            string
	}{
		{"", "Bad@Evil.TEST", KindAddress, "bad@evil.test", ""},
		{"", "<bad@evil.test>", KindAddress, "bad@evil.test", ""},
		{"", "mailto:bad@evil.test", KindAddress, "bad@evil.test", ""},
		{"", "evil.test", KindDomain, "evil.test", ""},
		{"", "EVIL.test.", KindDomain, "evil.test", ""},
		{"", "@evil.test", KindDomain, "evil.test", ""},
		{"", "*.evil.test", KindDomain, "evil.test", ""},
		{"", "bücher.test", KindDomain, "xn--bcher-kva.test", ""},
		{"", "Info@BÜCHER.test", KindAddress, "info@xn--bcher-kva.test", ""},
		{"", "xn--bcher-kva.test", KindDomain, "xn--bcher-kva.test", ""},
		{KindDomain, "bad@evil.test", "", "", "is an address"},
		{"", "com", "", "", "two labels"},
		{"", "co.uk", "", "", "public suffix"},
		{"", "github.io", "", "", "public suffix"},
		{"", "evil.co.uk", KindDomain, "evil.co.uk", ""},
		{"", "10.0.0.1", "", "", "IP address"},
		{"", "http://evil.test/x", "", "", "not a domain name"},
		{"", "a b@evil.test", "", "", "not an e-mail address"},
		{"", "", "", "", "empty"},
		{"", "   ", "", "", "empty"},
		{"other", "evil.test", "", "", "kind must be"},
		{"", strings.Repeat("a", 400) + ".test", "", "", "longer than"},
	}
	for _, tt := range tests {
		k, v, err := ParseValue(tt.kind, tt.in)
		if tt.err != "" {
			if err == nil || !strings.Contains(err.Error(), tt.err) || !IsValueError(err) {
				t.Errorf("ParseValue(%q, %q) = %q, %v; want error with %q", tt.kind, tt.in, v, err, tt.err)
			}
			continue
		}
		if err != nil || k != tt.wantKind || v != tt.want {
			t.Errorf("ParseValue(%q, %q) = %q, %q, %v; want %q, %q", tt.kind, tt.in, k, v, err, tt.wantKind, tt.want)
		}
	}
	if got := Display(KindDomain, "xn--bcher-kva.test"); got != "bücher.test" {
		t.Errorf("Display: %q", got)
	}
}

var org = &core.OrgContext{
	Domains:        []string{"corp.test"},
	TrustedDomains: []string{"lumenid.test"},
	Partners:       []core.OrgPartner{{Name: "Partner Test", Domains: []string{"partner.test"}}},
	Services:       []core.OrgService{{Name: "Corp Login", Domains: []string{"login.corp.test"}}, {Name: "Cloud", Domains: []string{"app.cloud.test"}}},
}

func TestOrgConflict(t *testing.T) {
	tests := []struct {
		kind, value string
		conflict    bool
		forceable   bool
	}{
		{KindDomain, "evil.test", false, false},
		{KindDomain, "corp.test", true, false},
		{KindDomain, "mail.corp.test", true, false},
		{KindAddress, "bob@corp.test", true, false},
		{KindAddress, "bob@mail.corp.test", true, false},
		{KindDomain, "notcorp.test", false, false},
		{KindDomain, "lumenid.test", true, true},
		{KindDomain, "x.lumenid.test", true, true},
		{KindDomain, "partner.test", true, true},
		{KindDomain, "cloud.test", true, true}, // covers the service domain app.cloud.test
		{KindAddress, "mallory@partner.test", false, false},
		{KindAddress, "x@lumenid.test", false, false},
	}
	for _, tt := range tests {
		c := OrgConflict(tt.kind, tt.value, org)
		if (c != nil) != tt.conflict || (c != nil && c.Forceable != tt.forceable) {
			t.Errorf("OrgConflict(%s %s) = %+v; want conflict %v forceable %v", tt.kind, tt.value, c, tt.conflict, tt.forceable)
		}
	}
	if OrgConflict(KindDomain, "corp.test", nil) != nil {
		t.Error("no context, no conflict")
	}
}

func TestSnapshotMatch(t *testing.T) {
	past := time.Now().Add(-time.Hour)
	future := time.Now().Add(time.Hour)
	s := newSnapshot([]Entry{
		{ID: 1, Kind: KindDomain, Value: "evil.test", Action: ActionReject},
		{ID: 2, Kind: KindAddress, Value: "bad@good.test", Action: ActionQuarantine},
		{ID: 3, Kind: KindDomain, Value: "old.test", Action: ActionReject, ExpiresAt: &past},
		{ID: 4, Kind: KindDomain, Value: "soon.test", Action: ActionReject, ExpiresAt: &future},
		{ID: 5, Kind: KindDomain, Value: "xn--bcher-kva.test", Action: ActionReject},
	})
	now := time.Now()
	tests := []struct {
		addr string
		want []uint
	}{
		{"x@evil.test", []uint{1}},
		{"X@EVIL.TEST", []uint{1}},
		{"x@mail.evil.test", []uint{1}},
		{"x@a.b.evil.test.", []uint{1}},
		{"x@notevil.test", nil},
		{"x@evil.test.example", nil},
		{"bad@good.test", []uint{2}},
		{"BAD@Good.Test", []uint{2}},
		{"other@good.test", nil},
		{"x@old.test", nil},
		{"x@soon.test", []uint{4}},
		{"x@bücher.test", []uint{5}},
		{"x@xn--bcher-kva.test", []uint{5}},
		{"not an address", nil},
	}
	for _, tt := range tests {
		var got []uint
		for _, e := range s.MatchAddress(tt.addr, now) {
			got = append(got, e.ID)
		}
		if !equal(got, tt.want) {
			t.Errorf("MatchAddress(%q) = %v, want %v", tt.addr, got, tt.want)
		}
	}
	if len(s.MatchAddress("x@soon.test", future.Add(time.Second))) != 0 {
		t.Error("an entry matches after its expiry")
	}
	if len(s.MatchDomain("www.evil.test", now)) != 1 || len(s.MatchDomain("evil.testing", now)) != 0 {
		t.Error("MatchDomain")
	}
	var nilSnap *Snapshot
	if nilSnap.MatchAddress("x@evil.test", now) != nil || nilSnap.Len() != 0 {
		t.Error("nil snapshot")
	}
}

func equal(a, b []uint) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), "sqlite", filepath.Join(t.TempDir(), "db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func newSvc(t *testing.T, db *store.DB, static []Entry) *Service {
	t.Helper()
	s, err := NewService(context.Background(), db, static, func() *core.OrgContext { return org }, nil)
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestServiceAdd(t *testing.T) {
	ctx := context.Background()
	s := newSvc(t, openDB(t), nil)
	e, err := s.Add(ctx, Input{Value: "Bad@Evil.test", Note: " phishing\x00 wave "}, "op", false)
	if err != nil {
		t.Fatal(err)
	}
	if e.ID == 0 || e.Kind != KindAddress || e.Value != "bad@evil.test" || e.Action != ActionReject || e.Note != "phishing wave" || e.CreatedBy != "op" || e.Source != SourceConsole {
		t.Fatalf("entry %+v", e)
	}
	if got := s.Lookup("BAD@evil.test"); len(got) != 1 || got[0].ID != e.ID {
		t.Fatalf("not in the snapshot after Add: %+v", got)
	}
	var ex *ExistsError
	if _, err := s.Add(ctx, Input{Value: "bad@evil.test"}, "op", false); !errors.As(err, &ex) || ex.Entry.ID != e.ID {
		t.Fatalf("duplicate: %v", err)
	}
	var c *Conflict
	if _, err := s.Add(ctx, Input{Value: "corp.test"}, "op", true); !errors.As(err, &c) || c.Forceable {
		t.Fatalf("own domain, even forced: %v", err)
	}
	if _, err := s.Add(ctx, Input{Value: "partner.test"}, "op", false); !errors.As(err, &c) || !c.Forceable {
		t.Fatalf("partner domain without force: %v", err)
	}
	if _, err := s.Add(ctx, Input{Value: "partner.test", Action: ActionQuarantine}, "root", true); err != nil {
		t.Fatalf("partner domain with force: %v", err)
	}
	past := time.Now().Add(-time.Minute)
	if _, err := s.Add(ctx, Input{Value: "x.test", ExpiresAt: &past}, "op", false); !IsValueError(err) {
		t.Fatalf("expiry in the past: %v", err)
	}
	if _, err := s.Add(ctx, Input{Value: "x.test", Action: "drop"}, "op", false); !IsValueError(err) {
		t.Fatalf("bad action: %v", err)
	}
	if _, err := s.Add(ctx, Input{Value: "x.test", Note: strings.Repeat("n", 301)}, "op", false); !IsValueError(err) {
		t.Fatalf("long note: %v", err)
	}
}

func TestServiceLimit(t *testing.T) {
	ctx := context.Background()
	s := newSvc(t, openDB(t), nil)
	s.max = 2
	if _, err := s.Add(ctx, Input{Value: "a.test"}, "op", false); err != nil {
		t.Fatal(err)
	}
	res, err := s.AddMany(ctx, []string{"b.test", "c.test"}, Input{}, "op", false)
	if !errors.Is(err, ErrFull) || len(res.Added) != 0 {
		t.Fatalf("over the limit: %v %+v", err, res)
	}
	if s.Snapshot().Len() != 1 {
		t.Fatal("a refused bulk add left entries")
	}
	if _, err := s.Add(ctx, Input{Value: "b.test"}, "op", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(ctx, Input{Value: "c.test"}, "op", false); !errors.Is(err, ErrFull) {
		t.Fatalf("full: %v", err)
	}
}

func TestServiceAddMany(t *testing.T) {
	ctx := context.Background()
	s := newSvc(t, openDB(t), nil)
	if _, err := s.Add(ctx, Input{Value: "dup.test"}, "op", false); err != nil {
		t.Fatal(err)
	}
	text := "evil.test\n# comment\nbad@x.test, other@x.test; EVIL.test\n\nco.uk\ncorp.test dup.test partner.test # trailing\n"
	values := SplitValues(text)
	res, err := s.AddMany(ctx, values, Input{Action: ActionQuarantine, Note: "wave 3"}, "op", false)
	if err != nil {
		t.Fatal(err)
	}
	var added []string
	for _, e := range res.Added {
		added = append(added, e.Value)
		if e.Action != ActionQuarantine || e.Note != "wave 3" {
			t.Errorf("entry %+v", e)
		}
	}
	if strings.Join(added, ",") != "evil.test,bad@x.test,other@x.test" {
		t.Errorf("added %v", added)
	}
	var skipped []string
	for _, sk := range res.Skipped {
		skipped = append(skipped, sk.Value)
	}
	if strings.Join(skipped, ",") != "co.uk,corp.test,partner.test,dup.test" {
		t.Errorf("skipped %+v", res.Skipped)
	}
	if _, err := s.AddMany(ctx, make([]string, MaxBulk+1), Input{}, "op", false); !IsValueError(err) {
		t.Errorf("too many values: %v", err)
	}
}

func TestServiceUpdateDelete(t *testing.T) {
	ctx := context.Background()
	s := newSvc(t, openDB(t), []Entry{{Kind: KindDomain, Value: "static.test", Action: ActionReject}})
	e, err := s.Add(ctx, Input{Value: "evil.test"}, "op", false)
	if err != nil {
		t.Fatal(err)
	}
	q := ActionQuarantine
	note := "changed"
	exp := time.Now().Add(time.Hour)
	before, after, err := s.Update(ctx, e.ID, Patch{Action: &q, Note: &note, SetExpiry: true, ExpiresAt: &exp})
	if err != nil {
		t.Fatal(err)
	}
	if before.Action != ActionReject || after.Action != ActionQuarantine || after.Note != "changed" || after.ExpiresAt == nil {
		t.Fatalf("update: %+v -> %+v", before, after)
	}
	if got := s.Lookup("x@evil.test"); len(got) != 1 || got[0].Action != ActionQuarantine {
		t.Fatalf("snapshot not replaced: %+v", got)
	}
	_, after, err = s.Update(ctx, e.ID, Patch{SetExpiry: true})
	if err != nil || after.ExpiresAt != nil {
		t.Fatalf("clear expiry: %+v %v", after, err)
	}
	past := time.Now().Add(-time.Hour)
	if _, _, err := s.Update(ctx, e.ID, Patch{SetExpiry: true, ExpiresAt: &past}); !IsValueError(err) {
		t.Fatalf("past expiry: %v", err)
	}
	if _, _, err := s.Update(ctx, 9999, Patch{Note: &note}); !errors.Is(err, ErrNotFound) {
		t.Fatalf("missing: %v", err)
	}

	st := s.Lookup("static.test")
	if len(st) != 1 || st[0].Source != SourceConfig {
		t.Fatalf("config entry: %+v", st)
	}
	if _, _, err := s.Update(ctx, st[0].ID, Patch{Note: &note}); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("update config entry: %v", err)
	}
	if _, err := s.Delete(ctx, st[0].ID); !errors.Is(err, ErrReadOnly) {
		t.Fatalf("delete config entry: %v", err)
	}

	d, err := s.Delete(ctx, e.ID)
	if err != nil || d.Value != "evil.test" {
		t.Fatalf("delete: %+v %v", d, err)
	}
	if len(s.Lookup("x@evil.test")) != 0 {
		t.Fatal("deleted entry still matches")
	}
	if _, err := s.Delete(ctx, e.ID); !errors.Is(err, ErrNotFound) {
		t.Fatalf("delete twice: %v", err)
	}
}

func TestConfigSync(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	s := newSvc(t, db, nil)
	console, err := s.Add(ctx, Input{Value: "both.test"}, "op", false)
	if err != nil {
		t.Fatal(err)
	}
	s.Hit(console.ID, time.Now())
	if err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}

	s = newSvc(t, db, []Entry{
		{Kind: KindDomain, Value: "both.test", Action: ActionQuarantine, Note: "from file"},
		{Kind: KindDomain, Value: "only.test", Action: ActionReject},
	})
	got := s.Lookup("both.test")
	if len(got) != 1 || got[0].Source != SourceConfig || got[0].Action != ActionQuarantine || got[0].Hits != 1 || got[0].ID != console.ID {
		t.Fatalf("console entry taken over by the file: %+v", got)
	}
	if got := s.Lookup("only.test"); len(got) != 1 || got[0].CreatedBy != "(config)" {
		t.Fatalf("config entry: %+v", got)
	}

	// Removed from the file: gone.
	s = newSvc(t, db, []Entry{{Kind: KindDomain, Value: "both.test", Action: ActionQuarantine, Note: "from file"}})
	if len(s.Lookup("only.test")) != 0 || len(s.Lookup("both.test")) != 1 {
		t.Fatal("entry removed from the file still listed")
	}
}

func TestRefreshSeesOtherInstance(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	a := newSvc(t, db, nil)
	b := newSvc(t, db, nil)
	e, err := a.Add(ctx, Input{Value: "evil.test"}, "op", false)
	if err != nil {
		t.Fatal(err)
	}
	if len(b.Lookup("evil.test")) != 0 {
		t.Fatal("b saw the change before a refresh")
	}
	if err := b.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if len(b.Lookup("evil.test")) != 1 {
		t.Fatal("refresh missed an added entry")
	}
	old := b.Snapshot()
	// Hits do not count as a change.
	a.Hit(e.ID, time.Now())
	if err := a.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(ctx); err != nil || b.Snapshot() != old {
		t.Fatalf("refresh reloaded for a hit: %v", err)
	}
	q := ActionQuarantine
	if _, _, err := a.Update(ctx, e.ID, Patch{Action: &q}); err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if got := b.Lookup("evil.test"); len(got) != 1 || got[0].Action != ActionQuarantine {
		t.Fatalf("refresh missed an update: %+v", got)
	}
	if _, err := a.Delete(ctx, e.ID); err != nil {
		t.Fatal(err)
	}
	if err := b.Refresh(ctx); err != nil || len(b.Lookup("evil.test")) != 0 {
		t.Fatalf("refresh missed a deletion: %v", err)
	}
}

func TestHits(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	s := newSvc(t, db, nil)
	e, err := s.Add(ctx, Input{Value: "evil.test"}, "op", false)
	if err != nil {
		t.Fatal(err)
	}
	t1 := time.Now().Add(-time.Minute).UTC().Truncate(time.Second)
	t2 := t1.Add(30 * time.Second)
	s.Hit(e.ID, t2)
	s.Hit(e.ID, t1)
	s.Hit(e.ID, t2)

	// Pending hits show in the list before they are written.
	page, err := s.List(ctx, store.BlocklistFilter{})
	if err != nil || len(page.Items) != 1 || page.Items[0].Hits != 3 || !page.Items[0].LastHitAt.Equal(t2) {
		t.Fatalf("list with pending hits: %+v %v", page.Items, err)
	}
	all, _ := db.AllBlocklist(ctx)
	if all[0].Hits != 0 {
		t.Fatal("a hit was written on the hot path")
	}
	if err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	all, _ = db.AllBlocklist(ctx)
	if all[0].Hits != 3 || all[0].LastHitAt == nil || !all[0].LastHitAt.Equal(t2) || all[0].Version != 1 {
		t.Fatalf("after flush: %+v", all[0])
	}
	s.Hit(e.ID, t2.Add(time.Second))
	s.Hit(4242, t2) // deleted meanwhile: skipped
	if err := s.Flush(ctx); err != nil {
		t.Fatal(err)
	}
	all, _ = db.AllBlocklist(ctx)
	if all[0].Hits != 4 {
		t.Fatalf("second flush: %d", all[0].Hits)
	}
}

func TestListFilters(t *testing.T) {
	ctx := context.Background()
	s := newSvc(t, openDB(t), []Entry{{Kind: KindDomain, Value: "static.test", Action: ActionReject}})
	soon := time.Now().Add(50 * time.Millisecond)
	for _, in := range []Input{
		{Value: "a@evil.test", Note: "Wave 100%"},
		{Value: "evil.test", Action: ActionQuarantine},
		{Value: "brief.test", ExpiresAt: &soon},
	} {
		if _, err := s.Add(ctx, in, "op", false); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(60 * time.Millisecond)
	count := func(f store.BlocklistFilter) int64 {
		p, err := s.List(ctx, f)
		if err != nil {
			t.Fatal(err)
		}
		return p.Total
	}
	for _, c := range []struct {
		f    store.BlocklistFilter
		want int64
	}{
		{store.BlocklistFilter{}, 4},
		{store.BlocklistFilter{Query: "EVIL"}, 2},
		{store.BlocklistFilter{Query: "100%"}, 1},
		{store.BlocklistFilter{Query: "_"}, 0},
		{store.BlocklistFilter{Kind: KindAddress}, 1},
		{store.BlocklistFilter{Action: ActionQuarantine}, 1},
		{store.BlocklistFilter{State: "expired"}, 1},
		{store.BlocklistFilter{State: "active"}, 3},
		{store.BlocklistFilter{Source: SourceConfig}, 1},
	} {
		if got := count(c.f); got != c.want {
			t.Errorf("%+v: %d, want %d", c.f, got, c.want)
		}
	}
	if len(s.Lookup("x@brief.test")) != 0 {
		t.Error("expired entry matches")
	}
	p, err := s.List(ctx, store.BlocklistFilter{Limit: 3})
	if err != nil || len(p.Items) != 3 || p.NextCursor == "" || p.Total != 4 {
		t.Fatalf("page 1: %+v %v", p, err)
	}
	p2, err := s.List(ctx, store.BlocklistFilter{Limit: 3, Cursor: p.NextCursor})
	if err != nil || len(p2.Items) != 1 || p2.NextCursor != "" || p2.Items[0].Value != "static.test" {
		t.Fatalf("page 2: %+v %v", p2, err)
	}
}

func TestRetentionDropsExpired(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	s := newSvc(t, db, nil)
	soon := time.Now().Add(20 * time.Millisecond)
	if _, err := s.Add(ctx, Input{Value: "brief.test", ExpiresAt: &soon}, "op", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Add(ctx, Input{Value: "kept.test"}, "op", false); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	if _, err := db.PurgeBefore(ctx, time.Now()); err != nil {
		t.Fatal(err)
	}
	if err := s.Refresh(ctx); err != nil {
		t.Fatal(err)
	}
	if s.Snapshot().Len() != 1 || len(s.Lookup("kept.test")) != 1 {
		t.Fatalf("after retention: %d entries", s.Snapshot().Len())
	}
}
