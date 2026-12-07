package plugins_test

import (
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Plugins handle attacker-controlled attachments and links. None may run a
// program, and none may write message content to disk: attachments,
// archives and images are analysed in memory with bounded reads. The only
// files plugins write are their own caches of remote data (feed lists,
// RDAP answers), listed here with the reason.
var diskAllowed = map[string]string{
	"domainage": "RDAP answer cache and bootstrap file (registry data, never message content)",
}

var forbidden = map[string]bool{
	"os.WriteFile": true, "os.Create": true, "os.CreateTemp": true, "os.MkdirTemp": true,
	"os.OpenFile": true, "ioutil.WriteFile": true, "ioutil.TempFile": true,
}

func TestPluginsNeverWriteMessageContentOrExec(t *testing.T) {
	err := filepath.WalkDir(".", func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() || !strings.HasSuffix(p, ".go") || strings.HasSuffix(p, "_test.go") {
			return err
		}
		pkg := strings.Split(filepath.ToSlash(p), "/")[0]
		f, err := parser.ParseFile(token.NewFileSet(), p, nil, 0)
		if err != nil {
			return err
		}
		for _, imp := range f.Imports {
			if v := strings.Trim(imp.Path.Value, `"`); v == "os/exec" || v == "plugin" {
				t.Errorf("%s imports %s: plugins never run programs", p, v)
			}
		}
		ast.Inspect(f, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			id, ok := sel.X.(*ast.Ident)
			if !ok {
				return true
			}
			if name := id.Name + "." + sel.Sel.Name; forbidden[name] {
				if _, ok := diskAllowed[pkg]; !ok {
					t.Errorf("%s uses %s: plugins must not write files", p, name)
				}
			}
			return true
		})
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
}
