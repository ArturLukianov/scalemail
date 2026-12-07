// Package archive keeps the raw bytes of every processed message as
// <dir>/YYYY/MM/DD/<id>.eml, the corpus a honeypot deployment collects for
// evaluation. Archiving is best effort: a full disk or any other error is
// logged and the mail goes on as if there were no archive.
package archive

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"scalemail/internal/core"
)

// File and directory modes: readable by the group that runs the backup,
// never by others. Messages are hostile content and may hold personal data.
const (
	fileMode = 0o640
	dirMode  = 0o750
)

// ErrNotFound means the message was not archived or has been pruned.
var ErrNotFound = errors.New("archive: not archived")

// Message IDs are ULIDs or UUIDs; anything else is refused rather than
// turned into a path.
var validID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

// validRel is the only shape a stored relative path may have; prunable
// also matches the sidecars.
var (
	validRel = regexp.MustCompile(`^[0-9]{4}/[0-9]{2}/[0-9]{2}/[A-Za-z0-9][A-Za-z0-9_-]{0,127}\.eml$`)
	prunable = regexp.MustCompile(`^[0-9]{4}/[0-9]{2}/[0-9]{2}/[A-Za-z0-9][A-Za-z0-9_-]{0,127}\.(?:eml|json)$`)
)

type Options struct {
	Dir string
	// MaxBytesTotal and MaxAge bound the archive; zero means no bound.
	MaxBytesTotal int64
	MaxAge        time.Duration
	Logger        *slog.Logger
}

type Archive struct {
	opts Options
	log  *slog.Logger
	now  func() time.Time
}

func New(opts Options) (*Archive, error) {
	if opts.Dir == "" {
		return nil, errors.New("archive: dir is required")
	}
	if err := os.MkdirAll(opts.Dir, dirMode); err != nil {
		return nil, fmt.Errorf("archive: %w", err)
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	return &Archive{opts: opts, log: opts.Logger, now: time.Now}, nil
}

// RelPath is where a message received at t is kept, relative to the
// archive directory.
func RelPath(id string, t time.Time) (string, error) {
	if !validID.MatchString(id) {
		return "", fmt.Errorf("archive: invalid message ID")
	}
	t = t.UTC()
	return fmt.Sprintf("%04d/%02d/%02d/%s.eml", t.Year(), int(t.Month()), t.Day(), id), nil
}

// Store writes the raw message and its sidecar atomically and returns the
// message's relative path. The sidecar <id>.json holds what the raw bytes
// do not: the envelope, the verdict and the recorded annotations and
// findings, so that an offline replay (eval/replay) can rebuild the
// message's context. The caller logs the error and carries on: the
// archive never decides whether mail is delivered.
func (a *Archive) Store(r *core.Result) (string, error) {
	m := r.Message
	t := m.ReceivedAt
	if t.IsZero() {
		t = a.now()
	}
	rel, err := RelPath(m.ID, t)
	if err != nil {
		return "", err
	}
	p := filepath.Join(a.opts.Dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), dirMode); err != nil {
		return "", fmt.Errorf("archive: %w", err)
	}
	side, err := json.Marshal(NewSidecar(r))
	if err != nil {
		return "", fmt.Errorf("archive: %s: %w", m.ID, err)
	}
	if err := writeAtomic(strings.TrimSuffix(p, ".eml")+".json", side); err != nil {
		return "", fmt.Errorf("archive: %s: %w", m.ID, err)
	}
	if err := writeAtomic(p, m.Raw); err != nil {
		return "", fmt.Errorf("archive: %s: %w", m.ID, err)
	}
	return rel, nil
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".arch-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after the rename
	if err := f.Chmod(fileMode); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// Open returns the archived message at a stored relative path.
func (a *Archive) Open(rel string) (io.ReadCloser, int64, error) {
	if !validRel.MatchString(rel) {
		return nil, 0, ErrNotFound
	}
	f, err := os.Open(filepath.Join(a.opts.Dir, filepath.FromSlash(rel)))
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		f.Close()
		if err == nil {
			err = ErrNotFound
		}
		return nil, 0, err
	}
	return f, st.Size(), nil
}

// SidecarPath is the file path of the sidecar of a stored message, or
// ErrNotFound for a path that is not one.
func (a *Archive) SidecarPath(rel string) (string, error) {
	if !validRel.MatchString(rel) {
		return "", ErrNotFound
	}
	return filepath.Join(a.opts.Dir, filepath.FromSlash(strings.TrimSuffix(rel, ".eml")+".json")), nil
}

type file struct {
	rel  string
	size int64
	day  time.Time
}

// Prune deletes files whose day is older than MaxAge and then the oldest
// files until the total is at most MaxBytesTotal, and removes the
// directories that became empty. Files are ordered by their path, which
// is their day, then by name (ULIDs sort by time).
func (a *Archive) Prune(ctx context.Context) error {
	if a.opts.MaxAge <= 0 && a.opts.MaxBytesTotal <= 0 {
		return nil
	}
	var files []file
	var total int64
	err := filepath.WalkDir(a.opts.Dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if d.IsDir() {
			return nil
		}
		rel, err := filepath.Rel(a.opts.Dir, p)
		if err != nil {
			return nil
		}
		rel = filepath.ToSlash(rel)
		if !prunable.MatchString(rel) {
			return nil // not ours (a temporary file, an operator's note)
		}
		day, err := time.Parse("2006/01/02", rel[:10])
		if err != nil {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return nil
		}
		files = append(files, file{rel: rel, size: info.Size(), day: day})
		total += info.Size()
		return nil
	})
	if err != nil {
		return fmt.Errorf("archive: prune: %w", err)
	}
	slices.SortFunc(files, func(x, y file) int { return strings.Compare(x.rel, y.rel) })

	removed, freed := 0, int64(0)
	cutoff := time.Time{}
	if a.opts.MaxAge > 0 {
		// A day directory goes once its whole day is older than MaxAge.
		cutoff = a.now().UTC().Add(-a.opts.MaxAge).Add(-24 * time.Hour)
	}
	for _, f := range files {
		old := !cutoff.IsZero() && f.day.Before(cutoff)
		big := a.opts.MaxBytesTotal > 0 && total > a.opts.MaxBytesTotal
		if !old && !big {
			break
		}
		if err := os.Remove(filepath.Join(a.opts.Dir, filepath.FromSlash(f.rel))); err != nil && !errors.Is(err, os.ErrNotExist) {
			a.log.Warn("archive: prune", "file", f.rel, "error", err)
			continue
		}
		total -= f.size
		freed += f.size
		removed++
	}
	a.removeEmptyDirs()
	if removed > 0 {
		a.log.Info("archive: pruned", "files", removed, "bytes", freed, "total_bytes", total)
	}
	return nil
}

// removeEmptyDirs removes empty day, month and year directories.
func (a *Archive) removeEmptyDirs() {
	var dirs []string
	_ = filepath.WalkDir(a.opts.Dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && d.IsDir() && p != a.opts.Dir {
			dirs = append(dirs, p)
		}
		return nil
	})
	// Deepest first, so a month goes after its days.
	slices.SortFunc(dirs, func(x, y string) int { return len(y) - len(x) })
	for _, d := range dirs {
		_ = os.Remove(d) // fails, as it should, when not empty
	}
}
