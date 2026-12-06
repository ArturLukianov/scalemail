package main

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPrepare(t *testing.T) {
	tests := []struct {
		name, in, want string
	}{
		{"crlf and no final newline", "Subject: a\r\n\r\nbody", "X-Eval-Tag: T\nSubject: a\n\nbody\n"},
		{"mbox From line dropped", "From someone Mon Jan  1\nSubject: a\n\nb\n", "X-Eval-Tag: T\nSubject: a\n\nb\n"},
		{"From header kept", "From: a@b.test\n\nb\n", "X-Eval-Tag: T\nFrom: a@b.test\n\nb\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := string(prepare([]byte(tt.in), "T")); got != tt.want {
				t.Errorf("prepare = %q, want %q", got, tt.want)
			}
		})
	}
}

func TestTagLine(t *testing.T) {
	got := tagLine("R1", "Spam", "0001.ab cd;x=y.eml")
	if want := "run=r1; label=spam; file=0001.ab_cd_x_y.eml"; got != want {
		t.Errorf("tagLine = %q, want %q", got, want)
	}
}

func TestCollectLabels(t *testing.T) {
	dir := t.TempDir()
	for _, p := range []string{"ham/1.eml", "spam/2.EML", "phishing/x/3.eml", "ham/notes.txt"} {
		full := filepath.Join(dir, p)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte("Subject: x\n\nx\n"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	jobs, err := collect(dir)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]string{}
	for _, j := range jobs {
		got[j.name] = j.label
	}
	want := map[string]string{"1.eml": "ham", "2.EML": "spam", "3.eml": "x"}
	if len(got) != len(want) {
		t.Fatalf("collect = %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Errorf("label of %s = %q, want %q", k, got[k], v)
		}
	}
}

func TestHasExtension(t *testing.T) {
	ehlo := "mail.corp.test\nPIPELINING\nSIZE 26214400\nSTARTTLS\n8BITMIME"
	for ext, want := range map[string]bool{"STARTTLS": true, "size": true, "SMTPUTF8": false, "mail.corp": false} {
		if got := hasExtension(ehlo, ext); got != want {
			t.Errorf("hasExtension(%q) = %v, want %v", ext, got, want)
		}
	}
}
