package main

import (
	"bufio"
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scalemail/internal/archive"
	"scalemail/internal/core"
	"scalemail/internal/store"
)

func fixture(t *testing.T) (dbPath, archDir string) {
	t.Helper()
	dir := t.TempDir()
	dbPath, archDir = filepath.Join(dir, "db"), filepath.Join(dir, "archive")
	db, err := store.Open(context.Background(), "sqlite", dbPath, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	arch, err := archive.New(archive.Options{Dir: archDir})
	if err != nil {
		t.Fatal(err)
	}
	day := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	for i, r := range []*core.Result{
		{Message: &core.Message{ID: "m1", ReceivedAt: day, Direction: core.Inbound,
			Envelope: core.Envelope{MailFrom: "a@evil.test", RcptTo: []string{"Jane.Doe@scalemail.test"}},
			Raw:      []byte("From: a@evil.test\r\nSubject: Jane, your invoice\r\n\r\nx\r\n"), Annotations: map[string]string{"trap": "true"},
			Findings: []core.Finding{{RuleID: "HEUR-URGENCY", Severity: core.SeverityWarning}}},
			Verdict: core.Verdict{Disposition: core.Reject, Score: 22}, Monitored: true},
		{Message: &core.Message{ID: "m2", ReceivedAt: day.Add(25 * time.Hour), Direction: core.Inbound,
			Envelope: core.Envelope{MailFrom: "b@ok.test", RcptTo: []string{"postmaster@scalemail.test"}},
			Raw:      []byte("Subject: hi\r\n\r\ny\r\n")},
			Verdict: core.Verdict{Disposition: core.Accept}},
	} {
		rel, err := arch.Store(r)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 {
			r.ArchivePath = rel
		}
		if err := db.Record(context.Background(), r); err != nil {
			t.Fatal(err)
		}
	}
	return dbPath, archDir
}

func readRecords(t *testing.T, path string) []Record {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	var out []Record
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatal(err)
		}
		out = append(out, r)
	}
	return out
}

func TestExportAnonymised(t *testing.T) {
	dbPath, archDir := fixture(t)
	out := filepath.Join(t.TempDir(), "export")
	n, err := run(context.Background(), options{db: dbPath, archiveDir: archDir, out: out, until: time.Now().Add(24 * time.Hour), anonymise: true})
	if err != nil || n != 2 {
		t.Fatalf("n=%d err=%v", n, err)
	}
	recs := readRecords(t, filepath.Join(out, "messages.jsonl"))
	r := recs[0]
	if r.ID != "m1" || r.Disposition != "reject" || !r.Monitored || !r.Trap || r.Day != "2026-12-01" || r.Label != "" ||
		len(r.Rules) != 1 || r.Rules[0].ID != "HEUR-URGENCY" || r.SenderDom != "evil.test" {
		t.Errorf("record %+v", r)
	}
	raw, _ := os.ReadFile(filepath.Join(out, "messages.jsonl"))
	for _, leak := range []string{"jane", "Jane", "invoice", "a@evil.test"} {
		if strings.Contains(string(raw), leak) {
			t.Errorf("anonymised export contains %q", leak)
		}
	}
	if !strings.HasSuffix(r.Recipients[0], "@scalemail.test") || len(r.Recipients[0]) != 16+len("@scalemail.test") {
		t.Errorf("recipient %q", r.Recipients[0])
	}
	if _, err := os.Stat(filepath.Join(out, "raw")); !os.IsNotExist(err) {
		t.Error("raw directory without -with-raw")
	}
	csvData, _ := os.ReadFile(filepath.Join(out, "daily.csv"))
	want := "day,total,accept,tag,quarantine,reject,tempfail,trap\n2026-12-01,1,0,0,0,1,0,1\n2026-12-02,1,1,0,0,0,0,0\n"
	if string(csvData) != want {
		t.Errorf("daily.csv\n%s", csvData)
	}

	// A second export uses a new salt.
	out2 := filepath.Join(t.TempDir(), "export")
	if _, err := run(context.Background(), options{db: dbPath, out: out2, until: time.Now().Add(24 * time.Hour), anonymise: true}); err != nil {
		t.Fatal(err)
	}
	if readRecords(t, filepath.Join(out2, "messages.jsonl"))[0].Recipients[0] == r.Recipients[0] {
		t.Error("same hash across exports")
	}
}

func TestExportWithRaw(t *testing.T) {
	dbPath, archDir := fixture(t)
	out := filepath.Join(t.TempDir(), "export")
	if _, err := run(context.Background(), options{db: dbPath, archiveDir: archDir, out: out, until: time.Now().Add(24 * time.Hour), withRaw: true}); err != nil {
		t.Fatal(err)
	}
	recs := readRecords(t, filepath.Join(out, "messages.jsonl"))
	if recs[0].Raw != "raw/m1.eml" || recs[1].Raw != "" || recs[0].Subject != "Jane, your invoice" {
		t.Errorf("records %+v", recs)
	}
	if b, _ := os.ReadFile(filepath.Join(out, "raw", "m1.eml")); !strings.Contains(string(b), "Subject: Jane") {
		t.Errorf("raw copy %q", b)
	}
	if sc, err := archive.ReadSidecar(filepath.Join(out, "raw", "m1.eml")); err != nil || sc.Disposition != "reject" || sc.Envelope.MailFrom != "a@evil.test" {
		t.Errorf("sidecar copy %+v %v", sc, err)
	}
	if _, err := run(context.Background(), options{db: dbPath, out: filepath.Join(t.TempDir(), "x"), withRaw: true, anonymise: true}); err == nil {
		t.Error("-with-raw and -anonymise together accepted")
	}
}
