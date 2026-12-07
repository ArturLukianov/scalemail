// Command gen writes the modern-attack samples to lab/attacks/samples and
// the manifest to lab/attacks/manifest.tsv. Run from the repository root:
//
//	go run ./lab/attacks/gen
package main

import (
	"fmt"
	"os"
	"path/filepath"

	"scalemail/lab/attacks"
)

func main() {
	dir := "lab/attacks"
	if len(os.Args) > 1 {
		dir = os.Args[1]
	}
	out := filepath.Join(dir, "samples")
	if err := os.MkdirAll(out, 0o755); err != nil {
		fail(err)
	}
	old, _ := filepath.Glob(filepath.Join(out, "*.eml"))
	for _, f := range old {
		os.Remove(f)
	}
	for _, s := range attacks.All() {
		if err := os.WriteFile(filepath.Join(out, s.ID+".eml"), s.Bytes(), 0o644); err != nil {
			fail(err)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest.tsv"), attacks.Manifest(), 0o644); err != nil {
		fail(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "manifest-i18n.tsv"), attacks.ManifestI18n(), 0o644); err != nil {
		fail(err)
	}
	fmt.Printf("gen: %d samples in %s\n", len(attacks.All()), out)
}

func fail(err error) {
	fmt.Fprintln(os.Stderr, "gen:", err)
	os.Exit(1)
}
