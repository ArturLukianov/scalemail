package api

import (
	"context"
	"strings"
	"testing"
	"time"

	"scalemail/internal/archive"
	"scalemail/internal/config"
	"scalemail/internal/core"
)

func TestArchiveTrapMonitor(t *testing.T) {
	arch, err := archive.New(archive.Options{Dir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	e := newEnv(t, func(o *Options) {
		o.Archive = arch
		o.Config.Policy.Mode = config.ModeMonitor
	})
	m := &core.Message{ID: "m9", ReceivedAt: base.Add(5 * time.Minute), Direction: core.Inbound,
		Envelope:    core.Envelope{MailFrom: "x@evil.test", RcptTo: []string{"trap@corp.test"}},
		Raw:         []byte("Subject: <b>win</b>\r\n\r\n<script>x</script>\r\n"),
		Annotations: map[string]string{"trap": "true"}}
	rel, err := arch.Store(&core.Result{Message: m})
	if err != nil {
		t.Fatal(err)
	}
	if err := e.db.Record(context.Background(), &core.Result{Message: m, Verdict: core.Verdict{Disposition: core.Reject, Score: 25},
		Monitored: true, ArchivePath: rel}); err != nil {
		t.Fatal(err)
	}

	if got := ids(t, e.do(req{target: "/api/messages?trap=true"})); got != "m9" {
		t.Errorf("trap filter: %q", got)
	}
	s := decode[messageSummary](t, e.do(req{target: "/api/messages/m9"}))
	if !s.Monitored || !s.Trap || !s.Archived || s.Disposition != "reject" {
		t.Errorf("summary %+v", s)
	}
	// Enforce-mode rows carry none of the new fields.
	rec := e.do(req{target: "/api/messages/m2"})
	for _, k := range []string{"monitored", "trap", "archived"} {
		if strings.Contains(rec.Body.String(), `"`+k+`"`) {
			t.Errorf("m2 JSON has %s: %s", k, rec.Body)
		}
	}

	rec = e.do(req{target: "/api/messages/m9/archive"})
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	h := rec.Header()
	if h.Get("Content-Type") != "text/plain" || h.Get("Content-Disposition") != `attachment; filename="m9.eml"` ||
		h.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(h.Get("Content-Security-Policy"), "default-src 'none'") {
		t.Errorf("headers %v", h)
	}
	if rec.Body.String() != string(m.Raw) {
		t.Errorf("body %q", rec.Body)
	}
	for _, id := range []string{"m1", "nope"} {
		if rec := e.do(req{target: "/api/messages/" + id + "/archive"}); rec.Code != 404 {
			t.Errorf("%s: %d", id, rec.Code)
		}
	}

	p := decode[policyView](t, e.do(req{target: "/api/config"}))
	if p.Mode != "monitor" {
		t.Errorf("mode %q", p.Mode)
	}
}
