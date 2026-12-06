// Package web holds the built web console (task 8) for the gateway to serve.
//
// `pnpm build` in this directory writes the console to dist/. Only
// dist/.keep is tracked, so that this embed directive compiles on a fresh
// checkout without Node; such a binary has no console and the API serves
// its placeholder page instead (see HasUI). The Docker image always builds
// the console first.
package web

import (
	"embed"
	"io/fs"
)

//go:embed all:dist
var dist embed.FS

// Dist returns the built console with index.html at its root.
func Dist() fs.FS {
	sub, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // "dist" is a valid path; fs.Sub cannot fail on it
	}
	return sub
}

// HasUI reports whether the console was built before the binary.
func HasUI() bool {
	_, err := fs.Stat(Dist(), "index.html")
	return err == nil
}
