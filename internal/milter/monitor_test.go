package milter

import (
	"errors"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/d--j/go-milter"

	"scalemail/internal/core"
)

type memArchive struct {
	mu   sync.Mutex
	ids  []string
	fail bool
}

func (a *memArchive) Store(r *core.Result) (string, error) {
	m := r.Message
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.fail {
		return "", errors.New("no space left on device")
	}
	a.ids = append(a.ids, m.ID)
	return "2026/12/07/" + m.ID + ".eml", nil
}

// In monitor mode every verdict is recorded as enforce mode would have
// decided it, and every message is delivered with the usual headers.
func TestMonitorDeliversAndRecordsWouldBe(t *testing.T) {
	arch := &memArchive{}
	h := startWith(t, nil, func(c *Config) { c.Monitor = true; c.Archive = arch })
	tests := []struct {
		name  string
		extra [][2]string
		disp  core.Disposition
	}{
		{"accept", nil, core.Accept},
		{"tag", [][2]string{{"X-Lab-Score", "6"}}, core.Tag},
		{"quarantine", [][2]string{{"X-Lab-Score", "12"}}, core.Quarantine},
		{"reject", [][2]string{{"X-Lab-Score", "25"}}, core.Reject},
		{"reject by action", [][2]string{{"X-Lab-Action", "reject"}}, core.Reject},
		{"tempfail", [][2]string{{"X-Fail", "1"}}, core.TempFail},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			o := h.send(t, mail{headers: basic(tt.extra...), body: "body\r\n"})
			res := h.rec.last(t)
			if o.act.Type != milter.ActionAccept {
				t.Errorf("action %s, want accept (delivered)", o.act)
			}
			if res.Verdict.Disposition != tt.disp || !res.Monitored {
				t.Errorf("recorded %s monitored=%v, want %s monitored", res.Verdict.Disposition, res.Monitored, tt.disp)
			}
			if res.ArchivePath != "2026/12/07/"+res.Message.ID+".eml" {
				t.Errorf("archive path %q", res.ArchivePath)
			}
			ops := headerOps(o.mods)
			var verdict, mode string
			for _, m := range ops["X-Scalemail-Verdict"] {
				verdict = strings.TrimSpace(m.HeaderValue)
			}
			for _, m := range ops["X-Scalemail-Mode"] {
				mode = strings.TrimSpace(m.HeaderValue)
			}
			if verdict != tt.disp.String() || mode != "monitor" {
				t.Errorf("headers verdict %q mode %q", verdict, mode)
			}
			subjTagged := false
			for _, m := range ops["Subject"] {
				subjTagged = subjTagged || strings.Contains(m.HeaderValue, SubjectTag)
			}
			if subjTagged != (tt.disp == core.Tag) {
				t.Errorf("subject tagged %v", subjTagged)
			}
		})
	}
	if entries, _ := os.ReadDir(h.qdir); len(entries) != 0 {
		t.Errorf("monitor mode held %d messages in quarantine", len(entries))
	}
}

// Enforce mode with an archive: the verdict is carried out and recorded
// unmarked; a failing archive does not change the outcome.
func TestArchiveFailureDoesNotStopMail(t *testing.T) {
	arch := &memArchive{fail: true}
	h := startWith(t, nil, func(c *Config) { c.Archive = arch })
	o := h.send(t, mail{headers: basic(), body: "body\r\n"})
	if o.act.Type != milter.ActionAccept {
		t.Fatalf("action %s, want accept", o.act)
	}
	res := h.rec.last(t)
	if res.Monitored || res.ArchivePath != "" {
		t.Errorf("monitored %v, archive path %q", res.Monitored, res.ArchivePath)
	}
	for _, m := range headerOps(o.mods)["X-Scalemail-Mode"] {
		t.Errorf("mode header in enforce mode: %q", m.HeaderValue)
	}
	o = h.send(t, mail{headers: basic([2]string{"X-Lab-Score", "25"}), body: "body\r\n"})
	if o.act.Type != milter.ActionRejectWithCode || o.act.SMTPCode != 550 {
		t.Errorf("enforce reject became %s", o.act)
	}
}
