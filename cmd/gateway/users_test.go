package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUserCommands(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.yaml")
	cfg := "database: {driver: sqlite, dsn: " + filepath.Join(dir, "db") + "}\nauth: {mode: local}\n"
	if err := os.WriteFile(cfgPath, []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
	run := func(stdin string, args ...string) (string, error) {
		var out, errOut bytes.Buffer
		err := runUser(cfgPath, args, strings.NewReader(stdin), &out, &errOut)
		return out.String() + errOut.String(), err
	}
	if out, err := run("correct horse battery\n", "add", "Root", "--role", "admin"); err != nil || !strings.Contains(out, "root created with role admin") {
		t.Fatalf("add: %v %s", err, out)
	}
	if _, err := run("short\n", "add", "bob"); err == nil {
		t.Error("short password accepted")
	}
	if _, err := run("", "add", "bob"); err == nil {
		t.Error("empty stdin accepted")
	}
	if out, err := run("another long password\n", "add", "--role", "operator", "bob"); err != nil || !strings.Contains(out, "role operator") {
		t.Fatalf("flags before the name: %v %s", err, out)
	}
	if _, err := run("", "disable", "root"); err == nil {
		t.Error("disabled the last administrator")
	}
	if _, err := run("", "disable", "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := run("a third long password\n", "passwd", "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := run("", "role", "bob", "observer"); err != nil {
		t.Fatal(err)
	}
	out, err := run("", "list")
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"root", "admin", "enabled", "bob", "observer", "disabled", "never"} {
		if !strings.Contains(out, want) {
			t.Errorf("list lacks %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "argon2") || strings.Contains(out, "password") {
		t.Errorf("list shows secrets:\n%s", out)
	}
	if _, err := run("", "delete", "bob"); err != nil {
		t.Fatal(err)
	}
	if _, err := run("", "frobnicate"); err == nil {
		t.Error("unknown command accepted")
	}
}
