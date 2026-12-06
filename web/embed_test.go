package web

import (
	"io/fs"
	"strings"
	"testing"
)

func TestDist(t *testing.T) {
	// .keep is tracked, so it is there with or without a build.
	if _, err := fs.Stat(Dist(), ".keep"); err != nil {
		t.Fatalf("dist/.keep missing from the embedded files: %v", err)
	}
	if !HasUI() {
		t.Skip("console not built (run pnpm build in web/); the gateway serves the placeholder")
	}
	b, err := fs.ReadFile(Dist(), "index.html")
	if err != nil {
		t.Fatal(err)
	}
	// The gateway's CSP forbids inline scripts: every <script> must load a file.
	for _, tag := range strings.Split(string(b), "<script")[1:] {
		head, _, _ := strings.Cut(tag, ">")
		if !strings.Contains(head, "src=") {
			t.Errorf("inline <script> in index.html: <script%s>", head)
		}
	}
	if strings.Contains(string(b), "<style") || strings.Contains(string(b), " style=") {
		t.Error("inline style in index.html; the CSP allows style-src 'self' only")
	}
}
