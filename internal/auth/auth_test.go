package auth

import (
	"context"
	"errors"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scalemail/internal/store"
)

var cheap = Argon2Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

func TestPasswordHash(t *testing.T) {
	h, err := HashPassword("correct horse battery", DefaultParams)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(h, "$argon2id$v=19$m=19456,t=2,p=1$") {
		t.Fatalf("encoding: %s", h)
	}
	h2, _ := HashPassword("correct horse battery", DefaultParams)
	if h == h2 {
		t.Error("the salt must be random")
	}
	if ok, rehash, err := VerifyPassword(h, "correct horse battery", DefaultParams); !ok || rehash || err != nil {
		t.Errorf("verify: %v %v %v", ok, rehash, err)
	}
	if ok, _, _ := VerifyPassword(h, "correct horse batterY", DefaultParams); ok {
		t.Error("wrong password accepted")
	}
	// A hash with weaker parameters still verifies and asks to be replaced.
	weak, _ := HashPassword("pw", cheap)
	if ok, rehash, _ := VerifyPassword(weak, "pw", DefaultParams); !ok || !rehash {
		t.Errorf("weak hash: ok %v rehash %v", ok, rehash)
	}
	for _, bad := range []string{
		"", "plain", "$argon2i$v=19$m=64,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
		"$argon2id$v=19$m=99999999,t=1,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA", // memory bomb
		"$argon2id$v=19$m=64,t=1,p=1$!!$aGFzaGhhc2hoYXNoaGFzaA",
	} {
		if ok, _, err := VerifyPassword(bad, "pw", DefaultParams); ok || err == nil {
			t.Errorf("%q: ok %v err %v", bad, ok, err)
		}
	}
}

func TestCheckPassword(t *testing.T) {
	for pw, want := range map[string]error{
		"short":                    ErrPasswordShort,
		"exactly12chr":             nil,
		"Alice.Example":            ErrPasswordName,
		strings.Repeat("x", 256):   nil,
		strings.Repeat("x", 257):   ErrPasswordLong,
		"пароль-пароль":            nil, // characters, not bytes
		"only lowercase is fine!!": nil,
	} {
		if err := CheckPassword("alice.example", pw); !errors.Is(err, want) {
			t.Errorf("%q: %v, want %v", pw, err, want)
		}
	}
}

func TestNormalizeName(t *testing.T) {
	if n, err := NormalizeName(" Alice@Corp.test "); err != nil || n != "alice@corp.test" {
		t.Errorf("%q %v", n, err)
	}
	for _, bad := range []string{"", "a b", "-x", strings.Repeat("a", 65), "<script>", "ä"} {
		if _, err := NormalizeName(bad); err == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

type clock struct{ t time.Time }

func (c *clock) now() time.Time      { return c.t }
func (c *clock) add(d time.Duration) { c.t = c.t.Add(d) }

func TestThrottle(t *testing.T) {
	c := &clock{t: time.Unix(1_800_000_000, 0)}
	th := NewThrottle()
	th.now = c.now
	for i := 0; i < 4; i++ {
		th.Fail("k")
		if w := th.Wait("k"); w != 0 {
			t.Fatalf("failure %d already waits %s", i+1, w)
		}
	}
	want := []time.Duration{30 * time.Second, time.Minute, 2 * time.Minute, 4 * time.Minute, 8 * time.Minute, 15 * time.Minute, 15 * time.Minute}
	for i, w := range want {
		th.Fail("k")
		if got := th.Wait("k"); got != w {
			t.Errorf("failure %d: wait %s, want %s", i+5, got, w)
		}
		c.add(w)
		if got := th.Wait("k"); got != 0 {
			t.Errorf("after waiting: %s", got)
		}
	}
	if th.Wait("other") != 0 {
		t.Error("keys are independent")
	}
	c.add(2 * time.Hour)
	th.Fail("k")
	if th.Wait("k") != 0 {
		t.Error("an old count must be forgotten")
	}
	th.Clear("k")
	if len(th.keys) != 0 {
		t.Error("clear")
	}
}

func TestThrottleBounded(t *testing.T) {
	th := NewThrottle()
	th.MaxKeys = 10
	for i := 0; i < 5; i++ {
		th.Fail("locked")
	}
	for i := 0; i < 100; i++ {
		th.Fail(string(rune('a' + i)))
	}
	if len(th.keys) > 11 {
		t.Errorf("%d keys kept", len(th.keys))
	}
	if th.Wait("locked") == 0 {
		t.Error("pruning lifted a lockout")
	}
}

func newService(t *testing.T) (*Service, *store.DB, *clock) {
	t.Helper()
	db, err := store.Open(context.Background(), "sqlite", filepath.Join(t.TempDir(), "db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	svc, err := New(db, Config{Mode: ModeLocal, Params: cheap, IdleTimeout: 2 * time.Hour, MaxLifetime: 12 * time.Hour}, nil)
	if err != nil {
		t.Fatal(err)
	}
	c := &clock{t: time.Now().UTC()}
	svc.now = c.now
	return svc, db, c
}

const pw = "correct horse battery"

func TestSessionLifecycle(t *testing.T) {
	ctx := context.Background()
	svc, _, c := newService(t)
	if _, err := svc.CreateUser(ctx, "alice", RoleOperator, pw); err != nil {
		t.Fatal(err)
	}
	if _, _, err := svc.Login(ctx, "alice", "wrong", "192.0.2.1", ""); !errors.Is(err, ErrBadCredentials) {
		t.Fatalf("wrong password: %v", err)
	}
	tok, u, err := svc.Login(ctx, "ALICE", pw, "192.0.2.1", "")
	if err != nil || u.Name != "alice" || u.Role != RoleOperator || u.LastLoginAt == nil {
		t.Fatalf("login: %v %+v", err, u)
	}

	// Idle timeout: use within 2 h keeps it alive.
	for i := 0; i < 5; i++ {
		c.add(110 * time.Minute)
		if _, err := svc.Authenticate(ctx, tok); err != nil {
			t.Fatalf("active session ended after %d steps: %v", i, err)
		}
	}
	// Absolute lifetime: 12 h after login it ends however active it is.
	c.add(110 * time.Minute)
	if _, err := svc.Authenticate(ctx, tok); err != nil {
		t.Fatalf("at 11 h: %v", err)
	}
	c.add(time.Hour)
	if _, err := svc.Authenticate(ctx, tok); !errors.Is(err, ErrNoSession) {
		t.Fatalf("past the lifetime: %v", err)
	}

	tok, _, _ = svc.Login(ctx, "alice", pw, "192.0.2.1", "")
	c.add(2*time.Hour + time.Second)
	if _, err := svc.Authenticate(ctx, tok); !errors.Is(err, ErrNoSession) {
		t.Fatalf("idle session: %v", err)
	}

	// Rotation: the old session ends at login.
	a, _, _ := svc.Login(ctx, "alice", pw, "192.0.2.1", "")
	b, _, _ := svc.Login(ctx, "alice", pw, "192.0.2.1", a)
	if a == b {
		t.Fatal("same session ID twice")
	}
	if _, err := svc.Authenticate(ctx, a); !errors.Is(err, ErrNoSession) {
		t.Error("old session survives login")
	}

	// Role change, disabling and password reset end the sessions.
	for name, change := range map[string]func() error{
		"role":     func() error { _, err := svc.SetRole(ctx, "alice", RoleObserver); return err },
		"disable":  func() error { _, err := svc.SetDisabled(ctx, "alice", true); return err },
		"password": func() error { return svc.ResetPassword(ctx, "alice", "a brand new password") },
	} {
		_, _ = svc.SetDisabled(ctx, "alice", false)
		_ = svc.ResetPassword(ctx, "alice", pw)
		tok, _, err := svc.Login(ctx, "alice", pw, "192.0.2.1", "")
		if err != nil {
			t.Fatal(name, err)
		}
		if err := change(); err != nil {
			t.Fatal(name, err)
		}
		if _, err := svc.Authenticate(ctx, tok); !errors.Is(err, ErrNoSession) {
			t.Errorf("session survives %s: %v", name, err)
		}
	}

	// Logout.
	_, _ = svc.SetDisabled(ctx, "alice", false)
	_ = svc.ResetPassword(ctx, "alice", pw)
	tok, _, _ = svc.Login(ctx, "alice", pw, "192.0.2.1", "")
	if u, err := svc.Logout(ctx, tok); err != nil || u.Name != "alice" {
		t.Fatal(err)
	}
	if _, err := svc.Authenticate(ctx, tok); !errors.Is(err, ErrNoSession) {
		t.Error("session survives logout")
	}
	for _, bad := range []string{"", "short", strings.Repeat("A", 43), strings.Repeat("!", 43)} {
		if _, err := svc.Authenticate(ctx, bad); !errors.Is(err, ErrNoSession) {
			t.Errorf("%q: %v", bad, err)
		}
	}
}

func TestLoginThrottledAndAudited(t *testing.T) {
	ctx := context.Background()
	svc, db, _ := newService(t)
	_, _ = svc.CreateUser(ctx, "alice", RoleObserver, pw)
	for i := 0; i < 5; i++ {
		_, _, _ = svc.Login(ctx, "alice", "nope", "192.0.2.1", "")
	}
	_, _, err := svc.Login(ctx, "alice", pw, "198.51.100.7", "")
	var te *ThrottledError
	if !errors.As(err, &te) || te.Wait <= 0 {
		t.Fatalf("user name key: %v", err)
	}
	// The address is throttled for other names too.
	_, _ = svc.CreateUser(ctx, "bob", RoleObserver, pw)
	if _, _, err := svc.Login(ctx, "bob", pw, "192.0.2.1", ""); !errors.As(err, &te) {
		t.Fatalf("address key: %v", err)
	}
	if _, _, err := svc.Login(ctx, "bob", pw, "198.51.100.7", ""); err != nil {
		t.Fatalf("other name from another address: %v", err)
	}
	page, err := db.ListAudit(ctx, store.AuditFilter{Action: ActionLogin, Limit: 100})
	if err != nil {
		t.Fatal(err)
	}
	var fail, throttled, ok int
	for _, e := range page.Items {
		switch e.Result {
		case ResultFailure:
			fail++
		case ResultThrottled:
			throttled++
		case ResultSuccess:
			ok++
		}
	}
	if fail != 5 || throttled != 2 || ok != 1 {
		t.Errorf("audit: %d failures, %d throttled, %d successes", fail, throttled, ok)
	}
}

func TestLastAdmin(t *testing.T) {
	ctx := context.Background()
	svc, _, _ := newService(t)
	root, _ := svc.CreateUser(ctx, "root", RoleAdmin, pw)
	if _, err := svc.SetRole(ctx, "root", RoleOperator); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("demote: %v", err)
	}
	if _, err := svc.SetDisabled(ctx, "root", true); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("disable: %v", err)
	}
	if err := svc.DeleteUser(ctx, nil, "root"); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("delete: %v", err)
	}
	_, _ = svc.CreateUser(ctx, "second", RoleAdmin, pw)
	if err := svc.DeleteUser(ctx, root, "root"); !errors.Is(err, ErrSelf) {
		t.Errorf("delete self: %v", err)
	}
	if _, err := svc.SetDisabled(ctx, "second", true); err != nil {
		t.Errorf("disable one of two: %v", err)
	}
	if _, err := svc.SetRole(ctx, "root", RoleObserver); !errors.Is(err, ErrLastAdmin) {
		t.Errorf("the disabled admin does not count: %v", err)
	}
	if _, err := svc.CreateUser(ctx, "Root", RoleObserver, pw); !errors.Is(err, ErrUserExists) {
		t.Errorf("names are case-insensitive: %v", err)
	}
	if _, err := svc.CreateUser(ctx, "x", "superuser", pw); !errors.Is(err, ErrBadRole) {
		t.Errorf("bad role: %v", err)
	}
}

func TestModeNone(t *testing.T) {
	db, err := store.Open(context.Background(), "sqlite", filepath.Join(t.TempDir(), "db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	svc, _ := New(db, Config{Params: cheap}, nil)
	if svc.Enabled() {
		t.Fatal("the default mode is none")
	}
	if u, err := svc.Authenticate(context.Background(), ""); err != nil || u != Anonymous || u.Role != RoleAdmin {
		t.Errorf("mode none: %+v %v", u, err)
	}
	if _, _, err := svc.Login(context.Background(), "a", "b", "", ""); !errors.Is(err, ErrLoginOff) {
		t.Errorf("login in mode none: %v", err)
	}
}

func TestRoles(t *testing.T) {
	if !RoleAdmin.AtLeast(RoleOperator) || RoleObserver.AtLeast(RoleOperator) || Role("x").AtLeast(RoleObserver) {
		t.Error("role order")
	}
	u := &User{Role: RoleAdmin, Disabled: true}
	if u.Can(RoleObserver) {
		t.Error("a disabled user can do nothing")
	}
}
