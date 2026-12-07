package feeds

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
)

// UserAgent is sent with every feed download.
const UserAgent = "scalemail-feeds/1.0"

var (
	errNotModified = errors.New("not modified")
	errTooLarge    = errors.New("feed exceeds the size limit")
)

// newHTTPClient returns a client that follows at most a few redirects, only
// to http(s), and drops the feed's own (secret) headers when a redirect
// leaves the original host. net/http already drops Authorization and Cookie
// but forwards custom headers such as Auth-Key.
func newHTTPClient() *http.Client {
	return &http.Client{
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "https" && req.URL.Scheme != "http" {
				return fmt.Errorf("redirect to scheme %q", req.URL.Scheme)
			}
			if req.URL.Host != via[0].URL.Host {
				req.Header.Del("Auth-Key")
			}
			return nil
		},
	}
}

// download fetches src into a new temporary file in dir. With prev set it
// asks conditionally and returns errNotModified on 304. The caller removes
// the file.
func download(ctx context.Context, client *http.Client, src Source, dir string, maxBytes int64, prev *cacheMeta) (path string, meta *cacheMeta, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, src.URL, nil)
	if err != nil {
		return "", nil, err
	}
	for k, vs := range src.Header {
		for _, v := range vs {
			req.Header.Add(k, v)
		}
	}
	req.Header.Set("User-Agent", UserAgent)
	if prev != nil {
		if prev.ETag != "" {
			req.Header.Set("If-None-Match", prev.ETag)
		}
		if prev.LastModified != "" {
			req.Header.Set("If-Modified-Since", prev.LastModified)
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusNotModified && prev != nil:
		return "", nil, errNotModified
	case resp.StatusCode != http.StatusOK:
		// The first line of the body explains errors like abuse.ch's 410.
		line, _ := io.ReadAll(io.LimitReader(resp.Body, 200))
		if i := bytes.IndexByte(line, '\n'); i >= 0 {
			line = line[:i]
		}
		return "", nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.ToValidUTF8(strings.TrimSpace(string(line)), "?"))
	}
	if resp.ContentLength > maxBytes {
		return "", nil, errTooLarge
	}

	tmp, err := os.CreateTemp(dir, ".download-*")
	if err != nil {
		return "", nil, err
	}
	defer func() {
		if err != nil {
			tmp.Close()
			os.Remove(tmp.Name())
		}
	}()
	h := sha256.New()
	n, err := io.Copy(io.MultiWriter(tmp, h), io.LimitReader(resp.Body, maxBytes+1))
	if err != nil {
		return "", nil, err
	}
	if n > maxBytes {
		return "", nil, errTooLarge
	}
	if err = tmp.Sync(); err != nil {
		return "", nil, err
	}
	if err = tmp.Close(); err != nil {
		return "", nil, err
	}
	return tmp.Name(), &cacheMeta{
		SHA256:       hex.EncodeToString(h.Sum(nil)),
		Size:         n,
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
	}, nil
}

// parseFile parses a downloaded or local file into a set. A zip archive
// (abuse.ch full exports are .csv.zip) is read through its first file.
func parseFile(f *os.File, size, maxBytes int64, feed Feed, allow allowList) (*Builder, error) {
	var r io.Reader = f
	magic := make([]byte, 4)
	if n, _ := f.ReadAt(magic, 0); n == 4 && string(magic) == "PK\x03\x04" {
		zr, err := zip.NewReader(f, size)
		if err != nil {
			return nil, fmt.Errorf("zip: %w", err)
		}
		var entry *zip.File
		for _, zf := range zr.File {
			if !zf.FileInfo().IsDir() {
				entry = zf
				break
			}
		}
		if entry == nil {
			return nil, errors.New("zip: no file in archive")
		}
		rc, err := entry.Open()
		if err != nil {
			return nil, fmt.Errorf("zip: %w", err)
		}
		defer rc.Close()
		// Bound the unpacked size too: a small zip can unpack to gigabytes.
		r = &limitReader{r: rc, n: 8 * maxBytes}
	}
	b := NewBuilder(allow)
	if err := feed.Parse(r, b.Add); err != nil {
		return nil, err
	}
	return b, nil
}

// limitReader is io.LimitReader that fails instead of ending quietly, so a
// cut-off feed is not taken for a complete one.
type limitReader struct {
	r io.Reader
	n int64
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}
