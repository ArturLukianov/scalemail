package feeds

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"time"
)

// The cache keeps the last good download of each feed so that a restart
// does not depend on the network. Per feed there are two files:
//
//	<name>-<sha256 prefix>.data  the body as downloaded
//	<name>.meta.json             which data file is current, its checksum and
//	                             the validators for conditional requests
//
// A new download is written to a temporary file, parsed, renamed to its data
// name, and only then is the meta file replaced (write and rename). Renaming
// the meta file is the commit: a crash at any point leaves either the old or
// the new state, never a mix.
type cacheMeta struct {
	File         string    `json:"file"`
	SHA256       string    `json:"sha256"`
	Size         int64     `json:"size"`
	ETag         string    `json:"etag,omitempty"`
	LastModified string    `json:"last_modified,omitempty"`
	FetchedAt    time.Time `json:"fetched_at"` // when the data was downloaded
	CheckedAt    time.Time `json:"checked_at"` // last successful request, 200 or 304
}

var safeName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$`)

func checkFeedName(name string) error {
	if !safeName.MatchString(name) {
		return fmt.Errorf("feed name %q: use letters, digits, '.', '_' and '-'", name)
	}
	return nil
}

func metaPath(dir, name string) string { return filepath.Join(dir, name+".meta.json") }

func readMeta(dir, name string) (*cacheMeta, error) {
	data, err := os.ReadFile(metaPath(dir, name))
	if err != nil {
		return nil, err
	}
	var m cacheMeta
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, fmt.Errorf("cache meta: %w", err)
	}
	// The meta file names the data file; never follow it out of the directory.
	if m.File == "" || filepath.Base(m.File) != m.File || !safeName.MatchString(m.File) {
		return nil, errors.New("cache meta: bad data file name")
	}
	return &m, nil
}

func writeMeta(dir, name string, m *cacheMeta) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(metaPath(dir, name), data)
}

// openData opens the current data file and checks it against the meta.
func openData(dir string, m *cacheMeta) (*os.File, error) {
	f, err := os.Open(filepath.Join(dir, m.File))
	if err != nil {
		return nil, err
	}
	h := sha256.New()
	n, err := io.Copy(h, f)
	if err == nil && (n != m.Size || hex.EncodeToString(h.Sum(nil)) != m.SHA256) {
		err = errors.New("cache data does not match its checksum")
	}
	if err == nil {
		_, err = f.Seek(0, io.SeekStart)
	}
	if err != nil {
		f.Close()
		return nil, err
	}
	return f, nil
}

func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*")
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name()) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// commitData moves a parsed download into place and makes it current.
func commitData(dir, name, tmpPath string, m *cacheMeta, prev *cacheMeta) error {
	m.File = fmt.Sprintf("%s-%s.data", name, m.SHA256[:16])
	if err := os.Rename(tmpPath, filepath.Join(dir, m.File)); err != nil {
		return err
	}
	if err := writeMeta(dir, name, m); err != nil {
		return err
	}
	if prev != nil && prev.File != m.File {
		os.Remove(filepath.Join(dir, prev.File))
	}
	return nil
}
