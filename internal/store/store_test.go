package store

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scalemail/internal/core"
)

// eachDB runs fn against SQLite always and against PostgreSQL when
// TEST_POSTGRES_DSN is set. The PostgreSQL schema is dropped and migrated
// again for every test, so the database must be a throwaway one.
func eachDB(t *testing.T, fn func(t *testing.T, s *DB)) {
	t.Helper()
	t.Run("sqlite", func(t *testing.T) {
		s, err := Open(context.Background(), "sqlite", filepath.Join(t.TempDir(), "test.db"), nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		fn(t, s)
	})
	dsn := os.Getenv("TEST_POSTGRES_DSN")
	t.Run("postgres", func(t *testing.T) {
		if dsn == "" {
			t.Skip("TEST_POSTGRES_DSN not set")
		}
		s, err := Open(context.Background(), "postgres", dsn, nil)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = s.Close() })
		if err := s.db.Migrator().DropTable(&RunMetric{}, &PluginRun{}, &Finding{}, &Artifact{}, &QuarantineEntry{}, &Message{}); err != nil {
			t.Fatal(err)
		}
		if err := s.migrate(context.Background()); err != nil {
			t.Fatal(err)
		}
		fn(t, s)
	})
}

type msgOpt func(*core.Result)

func testResult(id string, at time.Time, opts ...msgOpt) *core.Result {
	r := &core.Result{
		Message: &core.Message{
			ID:         id,
			ReceivedAt: at,
			Direction:  core.Inbound,
			Envelope:   core.Envelope{MailFrom: "sender@partner.test", RcptTo: []string{"alice@corp.test"}, ClientIP: "10.77.0.30"},
			Raw:        []byte("From: Partner <sender@partner.test>\r\nSubject: hello\r\n\r\nbody\r\n"),
		},
		Verdict: core.Verdict{Disposition: core.Accept},
	}
	for _, o := range opts {
		o(r)
	}
	return r
}

func withFinding(rule, plugin string, sev core.Severity) msgOpt {
	return func(r *core.Result) {
		f := core.Finding{RuleID: rule, Plugin: plugin, Severity: sev, Title: rule}
		r.Message.Findings = append(r.Message.Findings, f)
		r.Verdict.Score += f.EffectiveScore()
		r.Message.Score = r.Verdict.Score
	}
}

func withVerdict(d core.Disposition) msgOpt {
	return func(r *core.Result) { r.Verdict.Disposition = d }
}

func withRaw(raw string) msgOpt { return func(r *core.Result) { r.Message.Raw = []byte(raw) } }

func record(t *testing.T, s *DB, r *core.Result) {
	t.Helper()
	if err := s.Record(context.Background(), r); err != nil {
		t.Fatal(err)
	}
}

func TestRecordAndGet(t *testing.T) {
	eachDB(t, func(t *testing.T, s *DB) {
		ctx := context.Background()
		at := time.Date(2026, 12, 1, 10, 0, 0, 123456789, time.FixedZone("x", 3600))
		long := strings.Repeat("a", 5000)
		raw := "Received: from a\r\n\tby b\r\nFrom: =?utf-8?q?J=C3=BCrgen?= <j@partner.test>\r\n" +
			"Subject: =?utf-8?b?0J/RgNC40LLQtdGC?=\r\nX-Bad: \xff\x00zz\r\nReceived: from c\r\n\r\nignored"
		r := testResult("m1", at, withRaw(raw), withFinding("HEUR-A", "heuristics", core.SeverityWarning),
			withFinding("AUTH-B", "auth", core.SeverityCritical), withVerdict(core.Tag))
		r.Message.Direction = core.DirectionUnspecified
		r.Message.Artifacts = []core.Artifact{
			{ID: "a1", Type: core.ArtifactText, Value: long, Location: "body.plain", Source: "mime"},
			{ID: "a2", Type: core.ArtifactURL, Value: "https://evil.test/\x00x", Attrs: map[string]string{"text": "click"}},
			{ID: "a3", Type: core.ArtifactUnspecified, Value: "dropped"},
		}
		r.Runs = []core.PluginRun{
			{Plugin: "mime", Phase: core.PhaseExtract, Started: at, Duration: 2 * time.Millisecond},
			{Plugin: "llm", Phase: core.PhaseExpensive, Started: at.Add(2 * time.Millisecond), Duration: 8 * time.Millisecond,
				Metrics: map[string]float64{"tokens_in": 100, "cost_usd": 0.5}},
			{Plugin: "ioc", Phase: core.PhaseNetwork, Skipped: "early stop"},
		}
		record(t, s, r)

		m, err := s.GetMessage(ctx, "m1")
		if err != nil {
			t.Fatal(err)
		}
		if !m.ReceivedAt.Equal(at.Truncate(time.Microsecond)) {
			t.Errorf("received_at = %v, want %v", m.ReceivedAt, at)
		}
		checks := []struct{ name, got, want string }{
			{"subject", m.Subject, "Привет"},
			{"header_from", m.HeaderFrom, "Jürgen <j@partner.test>"},
			{"direction", m.Direction, "inbound"},
			{"disposition", m.Disposition, "tag"},
			{"state", m.State, StateNone},
			{"top_severity", m.TopSeverity, "critical"},
			{"rcpt", strings.Join(m.RcptTo, ","), "alice@corp.test"},
		}
		for _, c := range checks {
			if c.got != c.want {
				t.Errorf("%s = %q, want %q", c.name, c.got, c.want)
			}
		}
		if m.Score != 8 || m.FindingsCount != 2 {
			t.Errorf("score %d findings %d, want 8 and 2", m.Score, m.FindingsCount)
		}
		var names []string
		for _, h := range m.Headers {
			names = append(names, h.Name)
		}
		if got := strings.Join(names, ","); got != "Received,From,Subject,X-Bad,Received" {
			t.Errorf("header order %s", got)
		}
		if m.Headers[0].Value != "from a by b" || m.Headers[3].Value != "�zz" {
			t.Errorf("header values %q %q", m.Headers[0].Value, m.Headers[3].Value)
		}
		if len(m.Artifacts) != 2 || len(m.Artifacts[0].Value) != MaxTextArtifact || m.Artifacts[1].Value != "https://evil.test/x" {
			t.Errorf("artifacts not cut or cleaned: %d", len(m.Artifacts))
		}
		if m.Artifacts[1].Attrs["text"] != "click" {
			t.Errorf("attrs lost: %v", m.Artifacts[1].Attrs)
		}
		if m.BodyText != long || m.BodyTruncated {
			t.Errorf("body text from artifact not used")
		}
		if len(m.Runs) != 3 || m.Runs[1].Plugin != "llm" || len(m.Runs[1].Metrics) != 2 || m.Runs[2].Skipped != "early stop" {
			t.Errorf("runs %+v", m.Runs)
		}
		if m.ProcessingMs != 10 {
			t.Errorf("processing_ms = %v, want 10", m.ProcessingMs)
		}
		if m.Findings[0].RuleID != "HEUR-A" || m.Findings[0].Score != 3 || m.Findings[1].Score != 5 {
			t.Errorf("findings %+v", m.Findings)
		}

		// Recording again replaces, it does not duplicate children.
		record(t, s, testResult("m1", at, withFinding("HEUR-A", "heuristics", core.SeverityNotice)))
		m, err = s.GetMessage(ctx, "m1")
		if err != nil {
			t.Fatal(err)
		}
		if len(m.Findings) != 1 || len(m.Runs) != 0 || len(m.Artifacts) != 0 {
			t.Errorf("re-record kept old children: %d %d %d", len(m.Findings), len(m.Runs), len(m.Artifacts))
		}

		if _, err := s.GetMessage(ctx, "nope"); !errors.Is(err, ErrNotFound) {
			t.Errorf("missing message: %v", err)
		}
	})
}

func TestBodyTextFallback(t *testing.T) {
	tests := []struct {
		name, raw, want string
		truncated       bool
	}{
		{"plain", "Subject: x\r\n\r\nhello\r\n", "hello\r\n", false},
		{"multipart base64 koi8-r", "Content-Type: multipart/alternative; boundary=b\r\n\r\n--b\r\n" +
			"Content-Type: text/html\r\n\r\n<p>html</p>\r\n--b\r\nContent-Type: text/plain; charset=koi8-r\r\n" +
			"Content-Transfer-Encoding: base64\r\n\r\n0NLJ\r\n18XU\r\n--b--\r\n", "привет", false},
		{"html only", "Content-Type: text/html\r\n\r\n<b>bold</b> &amp; more", "bold  & more", false},
		{"long", "Subject: x\r\n\r\n" + strings.Repeat("я", MaxBodyText), strings.Repeat("я", MaxBodyText/2), true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, trunc := bodyText(&core.Message{Raw: []byte(tt.raw)})
			if got != tt.want || trunc != tt.truncated {
				t.Errorf("got %q (%v), want %q (%v)", truncate(got, 80), trunc, truncate(tt.want, 80), tt.truncated)
			}
		})
	}
}

func TestListMessages(t *testing.T) {
	eachDB(t, func(t *testing.T, s *DB) {
		ctx := context.Background()
		base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		record(t, s, testResult("a", base, withVerdict(core.Quarantine), withFinding("IOC-URL-MATCH", "ioc", core.SeverityCritical),
			withFinding("HEUR-X", "heuristics", core.SeverityCritical)))
		record(t, s, testResult("b", base.Add(time.Minute), withFinding("HEUR-X", "heuristics", core.SeverityWarning), withVerdict(core.Tag),
			func(r *core.Result) {
				r.Message.Direction = core.Outbound
				r.Message.Raw = []byte("Subject: 100% Off_Sale\r\n\r\n")
			}))
		// c and d share a timestamp: paging must still be exact.
		record(t, s, testResult("c", base.Add(2*time.Minute), func(r *core.Result) { r.Message.Envelope.RcptTo = []string{"Carol@Corp.test"} }))
		record(t, s, testResult("d", base.Add(2*time.Minute)))
		if err := s.PutQuarantine(ctx, &QuarantineEntry{MessageID: "a", State: StateHeld, HeldAt: base}); err != nil {
			t.Fatal(err)
		}

		ids := func(f Filter) string {
			t.Helper()
			p, err := s.ListMessages(ctx, f)
			if err != nil {
				t.Fatal(err)
			}
			var out []string
			for _, m := range p.Items {
				out = append(out, m.ID)
			}
			return strings.Join(out, ",")
		}
		five := 5
		tests := []struct {
			name string
			f    Filter
			want string
		}{
			{"all newest first", Filter{}, "d,c,b,a"},
			{"disposition", Filter{Disposition: "tag"}, "b"},
			{"direction", Filter{Direction: "outbound"}, "b"},
			{"state held", Filter{State: StateHeld}, "a"},
			{"state none", Filter{State: StateNone}, "d,c,b"},
			{"state released", Filter{State: StateReleased}, ""},
			{"rule", Filter{Rule: "HEUR-X"}, "b,a"},
			{"rule no match", Filter{Rule: "HEUR"}, ""},
			{"q recipient case-insensitive", Filter{Query: "carol@corp"}, "c"},
			{"q subject with like chars", Filter{Query: "100% off_"}, "b"},
			{"q percent alone is literal", Filter{Query: "%"}, "b"},
			{"q header from", Filter{Query: "PARTNER <"}, "d,c,a"},
			{"min score", Filter{MinScore: &five}, "a"},
			{"combined", Filter{Rule: "HEUR-X", Direction: "inbound"}, "a"},
		}
		for _, tt := range tests {
			if got := ids(tt.f); got != tt.want {
				t.Errorf("%s: got %q, want %q", tt.name, got, tt.want)
			}
		}

		var all []string
		cursor := ""
		for range 10 {
			p, err := s.ListMessages(ctx, Filter{Limit: 1, Cursor: cursor})
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range p.Items {
				all = append(all, m.ID)
			}
			if p.NextCursor == "" {
				break
			}
			cursor = p.NextCursor
		}
		if got := strings.Join(all, ","); got != "d,c,b,a" {
			t.Errorf("paging: %s", got)
		}
		p, err := s.ListMessages(ctx, Filter{Limit: 4})
		if err != nil || p.NextCursor != "" {
			t.Errorf("exact page should have no cursor: %q %v", p.NextCursor, err)
		}
		if _, err := s.ListMessages(ctx, Filter{Cursor: "!!"}); !errors.Is(err, ErrBadCursor) {
			t.Errorf("bad cursor: %v", err)
		}
	})
}

func TestStats(t *testing.T) {
	eachDB(t, func(t *testing.T, s *DB) {
		ctx := context.Background()
		clock := time.Date(2026, 12, 1, 12, 30, 0, 0, time.UTC)
		defer func(old func() time.Time) { now = old }(now)
		now = func() time.Time { return clock }

		run := func(plugin string, ms int, metrics map[string]float64) core.PluginRun {
			return core.PluginRun{Plugin: plugin, Phase: core.PhaseCheap, Duration: time.Duration(ms) * time.Millisecond, Metrics: metrics}
		}
		r1 := testResult("m1", clock.Add(-10*time.Minute), withFinding("HEUR-X", "heuristics", core.SeverityWarning), withVerdict(core.Tag))
		r1.Runs = []core.PluginRun{run("heuristics", 2, nil), run("llm", 100, map[string]float64{"tokens_in": 10, "cost_usd": 0.25})}
		r1.Runs[0].Findings, r1.Runs[0].Score = 1, 3
		r2 := testResult("m2", clock.Add(-70*time.Minute), withFinding("HEUR-X", "heuristics", core.SeverityWarning),
			withFinding("IOC-URL-MATCH", "ioc", core.SeverityCritical), withVerdict(core.Quarantine))
		r2.Runs = []core.PluginRun{run("heuristics", 4, nil), run("llm", 300, map[string]float64{"tokens_in": 10, "cost_usd": 0.5, "cache_hit": 1})}
		r2.Runs[0].Error = "boom"
		r3 := testResult("m3", clock.Add(-26*time.Hour), withFinding("HEUR-X", "heuristics", core.SeverityWarning))
		r3.Runs = []core.PluginRun{run("heuristics", 1, nil), {Plugin: "llm", Skipped: "when is false"}}
		for _, r := range []*core.Result{r1, r2, r3} {
			record(t, s, r)
		}
		if err := s.PutQuarantine(ctx, &QuarantineEntry{MessageID: "m2", State: StateHeld, HeldAt: clock}); err != nil {
			t.Fatal(err)
		}

		o, err := s.Overview(ctx, clock.Add(-24*time.Hour), time.Hour)
		if err != nil {
			t.Fatal(err)
		}
		if o.Total != 2 || o.ByDisposition["tag"] != 1 || o.ByDisposition["quarantine"] != 1 || o.ByDirection["inbound"] != 2 {
			t.Errorf("counts %+v", o)
		}
		if o.QuarantineHeld != 1 || o.LLMCalls != 1 || o.LLMCostUSD != 0.75 {
			t.Errorf("held %d llm %d cost %v", o.QuarantineHeld, o.LLMCalls, o.LLMCostUSD)
		}
		if o.LatencyP50 != 102 || o.LatencyP95 != 304 {
			t.Errorf("latency %v %v", o.LatencyP50, o.LatencyP95)
		}
		if len(o.Series) != 25 {
			t.Fatalf("series has %d buckets", len(o.Series))
		}
		lastTwo := o.Series[len(o.Series)-2:]
		if lastTwo[0].Counts["quarantine"] != 1 || lastTwo[1].Counts["tag"] != 1 || lastTwo[1].Counts["reject"] != 0 {
			t.Errorf("series tail %+v", lastTwo)
		}
		if len(o.TopRules) != 2 || o.TopRules[0].RuleID != "HEUR-X" || o.TopRules[0].Count != 2 {
			t.Errorf("top rules %+v", o.TopRules)
		}

		ps, err := s.PluginStats(ctx, clock.Add(-30*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		h, l := ps["heuristics"], ps["llm"]
		if h == nil || l == nil {
			t.Fatalf("plugin stats %+v", ps)
		}
		if h.Runs != 3 || h.Errors != 1 || h.Findings != 1 || h.ScoreTotal != 3 || h.P50 != 2 || h.P95 != 4 {
			t.Errorf("heuristics %+v", h)
		}
		if l.Runs != 2 || l.Skipped != 1 || l.MetricsSum["cost_usd"] != 0.75 || l.MetricsSum["tokens_in"] != 20 {
			t.Errorf("llm %+v", l)
		}

		rc, err := s.RuleCounts(ctx, clock.Add(-30*24*time.Hour))
		if err != nil {
			t.Fatal(err)
		}
		if len(rc) != 2 || rc[0].RuleID != "HEUR-X" || rc[0].Count != 3 || rc[0].Plugin != "heuristics" ||
			!rc[0].LastSeen.Equal(clock.Add(-10*time.Minute)) {
			t.Errorf("rule counts %+v", rc)
		}
	})
}

func TestQuarantineEntriesAndPurge(t *testing.T) {
	eachDB(t, func(t *testing.T, s *DB) {
		ctx := context.Background()
		old := time.Now().Add(-40 * 24 * time.Hour)
		r := testResult("old", old, withFinding("HEUR-X", "heuristics", core.SeverityWarning))
		r.Runs = []core.PluginRun{{Plugin: "llm", Metrics: map[string]float64{"cost_usd": 1}}}
		record(t, s, r)
		record(t, s, testResult("new", time.Now()))
		e := &QuarantineEntry{MessageID: "old", State: StateHeld, MailFrom: "a@b", RcptTo: StringList{"x@y", "z@w"}, HeldAt: old}
		if err := s.PutQuarantine(ctx, e); err != nil {
			t.Fatal(err)
		}
		got, err := s.GetQuarantine(ctx, "old")
		if err != nil || got.State != StateHeld || strings.Join(got.RcptTo, ",") != "x@y,z@w" {
			t.Fatalf("get %+v %v", got, err)
		}
		if _, err := s.GetQuarantine(ctx, "new"); !errors.Is(err, ErrNotFound) {
			t.Errorf("no entry: %v", err)
		}
		if err := s.SetQuarantineState(ctx, "missing", StateDeleted, ""); !errors.Is(err, ErrNotFound) {
			t.Errorf("set missing: %v", err)
		}
		list, err := s.QuarantineBefore(ctx, time.Now().Add(-30*24*time.Hour), StateHeld, StateReleased)
		if err != nil || len(list) != 1 {
			t.Fatalf("before: %v %v", list, err)
		}

		// A held entry survives the purge of its record; the quarantine
		// deletes the file first and marks it.
		n, err := s.PurgeBefore(ctx, time.Now().Add(-30*24*time.Hour))
		if err != nil || n != 1 {
			t.Fatalf("purge %d %v", n, err)
		}
		if _, err := s.GetQuarantine(ctx, "old"); err != nil {
			t.Errorf("held entry purged: %v", err)
		}
		if err := s.SetQuarantineState(ctx, "old", StateDeleted, ""); err != nil {
			t.Fatal(err)
		}
		if _, err := s.PurgeBefore(ctx, time.Now().Add(-30*24*time.Hour)); err != nil {
			t.Fatal(err)
		}
		if _, err := s.GetQuarantine(ctx, "old"); !errors.Is(err, ErrNotFound) {
			t.Errorf("deleted entry kept: %v", err)
		}
		for _, model := range []any{&Finding{}, &PluginRun{}, &RunMetric{}} {
			var c int64
			s.db.Model(model).Count(&c)
			if c != 0 {
				t.Errorf("%T: %d orphans", model, c)
			}
		}
		if _, err := s.GetMessage(ctx, "new"); err != nil {
			t.Errorf("new message purged: %v", err)
		}
	})
}

func TestSeed(t *testing.T) {
	eachDB(t, func(t *testing.T, s *DB) {
		if err := Seed(context.Background(), s, nil, 60, 1); err != nil {
			t.Fatal(err)
		}
		p, err := s.ListMessages(context.Background(), Filter{Limit: 200})
		if err != nil || len(p.Items) != 60 {
			t.Fatalf("%d %v", len(p.Items), err)
		}
	})
}

// SQLite keeps times as text; sub-second values of different lengths must
// still sort and compare by time, or paging skips messages.
func TestTimeOrdering(t *testing.T) {
	eachDB(t, func(t *testing.T, s *DB) {
		base := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
		offsets := []time.Duration{0, 5 * time.Millisecond, 123456 * time.Microsecond, 500 * time.Millisecond, time.Second, 10 * time.Microsecond}
		for i, off := range offsets {
			record(t, s, testResult(string(rune('a'+i)), base.Add(off)))
		}
		var got []string
		cursor := ""
		for range 10 {
			p, err := s.ListMessages(context.Background(), Filter{Limit: 2, Cursor: cursor})
			if err != nil {
				t.Fatal(err)
			}
			for _, m := range p.Items {
				got = append(got, m.ID)
			}
			if cursor = p.NextCursor; cursor == "" {
				break
			}
		}
		if g := strings.Join(got, ""); g != "edcbfa" {
			t.Errorf("order %s, want edcbfa", g)
		}
	})
}

func TestPluginErrorsGroupsByText(t *testing.T) {
	eachDB(t, func(t *testing.T, s *DB) {
		now := time.Now().UTC()
		for i, e := range []string{"timeout", "", "timeout", "bad answer"} {
			if err := s.db.Create(&Message{ID: fmt.Sprintf("m%d", i), ReceivedAt: now}).Error; err != nil {
				t.Fatal(err)
			}
			run := PluginRun{MessageID: fmt.Sprintf("m%d", i), Plugin: "llm", Phase: "expensive", Error: e,
				ReceivedAt: now.Add(time.Duration(i) * time.Second), StartedAt: now}
			if err := s.db.Create(&run).Error; err != nil {
				t.Fatal(err)
			}
		}
		got, err := s.PluginErrors(context.Background(), "llm", now.Add(-time.Hour), 20)
		if err != nil || len(got) != 2 {
			t.Fatalf("%+v %v", got, err)
		}
		if got[0].Error != "bad answer" || got[0].Count != 1 || got[0].MessageID != "m3" {
			t.Errorf("latest first: %+v", got[0])
		}
		if got[1].Error != "timeout" || got[1].Count != 2 || got[1].MessageID != "m2" {
			t.Errorf("grouped: %+v", got[1])
		}
		if other, _ := s.PluginErrors(context.Background(), "ioc", now.Add(-time.Hour), 20); len(other) != 0 {
			t.Errorf("another plugin's errors: %+v", other)
		}
	})
}
