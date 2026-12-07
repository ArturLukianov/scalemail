package archive

import (
	"context"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"

	"scalemail/internal/core"
)

func quiet() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestStoreAndOpen(t *testing.T) {
	dir := t.TempDir()
	a, err := New(Options{Dir: dir, Logger: quiet()})
	if err != nil {
		t.Fatal(err)
	}
	at := time.Date(2026, 12, 7, 23, 30, 0, 0, time.FixedZone("x", 3*3600))
	rel, err := a.Store(&core.Result{Message: &core.Message{ID: "01JABCDEF", ReceivedAt: at, Raw: []byte("Subject: hi\r\n\r\nbody\r\n")}})
	if err != nil {
		t.Fatal(err)
	}
	if rel != "2026/12/07/01JABCDEF.eml" {
		t.Errorf("rel %q: the day is the UTC day", rel)
	}
	st, err := os.Stat(filepath.Join(dir, rel))
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0o640 {
		t.Errorf("file mode %v, want 0640", st.Mode().Perm())
	}
	dst, _ := os.Stat(filepath.Join(dir, "2026/12/07"))
	if dst.Mode().Perm()&^0o750 != 0 {
		t.Errorf("dir mode %v, want at most 0750", dst.Mode().Perm())
	}
	rc, n, err := a.Open(rel)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	rc.Close()
	if int64(len(b)) != n || string(b) != "Subject: hi\r\n\r\nbody\r\n" {
		t.Errorf("read back %q", b)
	}
	entries, _ := os.ReadDir(filepath.Join(dir, "2026/12/07"))
	if len(entries) != 2 {
		t.Errorf("want the message and its sidecar, got %v", entries)
	}
	sc, err := ReadSidecar(filepath.Join(dir, rel))
	if err != nil || sc.ID != "01JABCDEF" {
		t.Errorf("sidecar %+v %v", sc, err)
	}
}

func TestRefusesPaths(t *testing.T) {
	a, _ := New(Options{Dir: t.TempDir(), Logger: quiet()})
	if _, err := a.Store(&core.Result{Message: &core.Message{ID: "../x", Raw: []byte("x")}}); err == nil {
		t.Error("stored a message with a path in its ID")
	}
	for _, rel := range []string{"../etc/passwd", "2026/12/07/../../x.eml", "/etc/passwd", "2026/12/07/a.txt"} {
		if _, _, err := a.Open(rel); err != ErrNotFound {
			t.Errorf("Open(%q) = %v, want ErrNotFound", rel, err)
		}
	}
}

// A store that cannot write returns an error; the caller only logs it.
func TestStoreFailureIsAnError(t *testing.T) {
	dir := t.TempDir()
	a, _ := New(Options{Dir: dir, Logger: quiet()})
	// A file where the year directory should be makes MkdirAll fail, as a
	// full or read-only disk would.
	if err := os.WriteFile(filepath.Join(dir, "2026"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := a.Store(&core.Result{Message: &core.Message{ID: "01A", ReceivedAt: time.Date(2026, 1, 2, 0, 0, 0, 0, time.UTC), Raw: []byte("x")}}); err == nil {
		t.Error("no error")
	}
}

func TestPrune(t *testing.T) {
	dir := t.TempDir()
	now := time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)
	a, _ := New(Options{Dir: dir, MaxAge: 5 * 24 * time.Hour, MaxBytesTotal: 25, Logger: quiet()})
	a.now = func() time.Time { return now }
	// Raw files only, so the sizes are exact; sidecars are pruned the same way.
	put := func(id string, day time.Time, size int) {
		t.Helper()
		rel, _ := RelPath(id, day)
		p := filepath.Join(dir, rel)
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, make([]byte, size), 0o640); err != nil {
			t.Fatal(err)
		}
	}
	put("A1", now.AddDate(0, 0, -30), 1) // too old
	put("B1", now.AddDate(0, 0, -3), 10)
	put("B2", now.AddDate(0, 0, -2), 10)
	put("C1", now, 10) // 30 bytes young: B1 goes for the size bound
	if err := os.WriteFile(filepath.Join(dir, "README"), []byte("operator note"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := a.Prune(context.Background()); err != nil {
		t.Fatal(err)
	}
	var left []string
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if !d.IsDir() {
			r, _ := filepath.Rel(dir, p)
			left = append(left, filepath.ToSlash(r))
		}
		return nil
	})
	want := []string{"2026/12/08/B2.eml", "2026/12/10/C1.eml", "README"}
	if len(left) != len(want) {
		t.Fatalf("left %v, want %v", left, want)
	}
	for i := range want {
		if left[i] != want[i] {
			t.Fatalf("left %v, want %v", left, want)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "2026/11")); !os.IsNotExist(err) {
		t.Error("empty month directory left behind")
	}
}
