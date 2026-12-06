package api

import (
	"embed"
	"errors"
	"io"
	"io/fs"
	"net/http"
	"path"
	"strings"
)

// The placeholder until the front end of task 8 is built into web/dist and
// passed in Options.UI.
//
//go:embed placeholder
var placeholderFS embed.FS

func placeholderUI() fs.FS {
	sub, err := fs.Sub(placeholderFS, "placeholder")
	if err != nil {
		panic(err)
	}
	return sub
}

// ui serves files from the UI file system and index.html for client-side
// routes. A missing file that looks like an asset (it has an extension) is a
// 404, so that a broken build does not answer script requests with HTML.
func (s *server) ui() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		name := strings.TrimPrefix(path.Clean("/"+r.URL.Path), "/")
		if name == "" {
			name = "index.html"
		}
		st, err := fs.Stat(s.opts.UI, name)
		switch {
		case err == nil && !st.IsDir():
		case (err == nil || errors.Is(err, fs.ErrNotExist)) && path.Ext(name) == "":
			name = "index.html"
		default:
			http.NotFound(w, r)
			return
		}
		if name == "index.html" {
			w.Header().Set("Cache-Control", "no-cache")
		}
		f, err := s.opts.UI.Open(name)
		if err != nil {
			http.NotFound(w, r)
			return
		}
		defer f.Close()
		st, err = f.Stat()
		if err != nil {
			http.NotFound(w, r)
			return
		}
		rs, ok := f.(io.ReadSeeker)
		if !ok {
			http.Error(w, "file not seekable", http.StatusInternalServerError)
			return
		}
		// ServeContent rather than FileServer: no directory listings and no
		// redirect of /index.html.
		http.ServeContent(w, r, name, st.ModTime(), rs)
	})
}
