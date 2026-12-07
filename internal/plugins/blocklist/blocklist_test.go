package blocklist

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	bl "scalemail/internal/blocklist"
	"scalemail/internal/config"
	"scalemail/internal/core"
	"scalemail/internal/pipeline"
	"scalemail/internal/store"
)

func newList(t *testing.T, inputs ...bl.Input) *bl.Service {
	t.Helper()
	ctx := context.Background()
	db, err := store.Open(ctx, "sqlite", filepath.Join(t.TempDir(), "db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	s, err := bl.NewService(ctx, db, nil, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, in := range inputs {
		if _, err := s.Add(ctx, in, "test", false); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func msg(mailFrom, headers string) *core.Message {
	return &core.Message{
		Envelope: core.Envelope{MailFrom: mailFrom},
		Raw:      []byte(headers + "Subject: hi\r\n\r\nbody\r\n"),
	}
}

func TestFields(t *testing.T) {
	list := newList(t,
		bl.Input{Value: "evil.test"},
		bl.Input{Value: "mallory@partner.test", Action: bl.ActionQuarantine},
	)
	p := New(list, false)
	tests := []struct {
		name     string
		m        *core.Message
		action   core.Action
		evidence string
	}{
		{"clean", msg("a@good.test", "From: a@good.test\r\n"), core.ActionNone, ""},
		{"envelope", msg("x@evil.test", "From: a@good.test\r\n"), core.ActionReject, "envelope.from x@evil.test matched domain entry evil.test"},
		{"envelope with brackets", msg("<x@Mail.Evil.test>", "From: a@good.test\r\n"), core.ActionReject, "envelope.from"},
		{"from", msg("", "From: \"Bank\" <x@evil.test>\r\n"), core.ActionReject, "header.From x@evil.test"},
		{"from subdomain", msg("a@good.test", "From: x@sub.evil.test\r\n"), core.ActionReject, "header.From"},
		{"no partial label", msg("a@notevil.test", "From: x@notevil.test\r\n"), core.ActionNone, ""},
		{"second from header", msg("a@good.test", "From: a@good.test\r\nFrom: x@evil.test\r\n"), core.ActionReject, "header.From x@evil.test"},
		{"from list", msg("a@good.test", "From: a@good.test, x@evil.test\r\n"), core.ActionReject, "header.From"},
		{"malformed from", msg("a@good.test", "From: <<x@evil.test\r\n"), core.ActionReject, "header.From x@evil.test"},
		{"reply-to", msg("a@good.test", "From: a@good.test\r\nReply-To: x@evil.test\r\n"), core.ActionReject, "header.Reply-To"},
		{"sender", msg("a@good.test", "From: a@good.test\r\nSender: x@evil.test\r\n"), core.ActionReject, "header.Sender"},
		{"address quarantine", msg("a@good.test", "From: Mallory@Partner.test\r\n"), core.ActionQuarantine, "address entry mallory@partner.test"},
		{"other partner address", msg("a@good.test", "From: alice@partner.test\r\n"), core.ActionNone, ""},
		{"reject wins", msg("x@evil.test", "From: mallory@partner.test\r\n"), core.ActionReject, "envelope.from"},
		{"display name only", msg("a@good.test", "From: \"x@evil.test\" <a@good.test>\r\n"), core.ActionNone, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d, err := p.Process(context.Background(), tt.m)
			if err != nil {
				t.Fatal(err)
			}
			if tt.action == core.ActionNone {
				if len(d.Findings) != 0 {
					t.Fatalf("unexpected finding %+v", d.Findings)
				}
				return
			}
			if len(d.Findings) != 1 {
				t.Fatalf("findings %+v", d.Findings)
			}
			f := d.Findings[0]
			if f.RuleID != Rule || f.Severity != core.SeverityCritical || f.Action != tt.action || !strings.Contains(f.Evidence, tt.evidence) {
				t.Fatalf("finding %+v", f)
			}
			if d.Annotations[AnnotationEntries] == "" {
				t.Fatal("no entry annotation")
			}
		})
	}
}

func TestOutboundSkippedByDefault(t *testing.T) {
	list := newList(t, bl.Input{Value: "evil.test"})
	m := msg("x@evil.test", "From: x@evil.test\r\n")
	m.Envelope.AuthUser = "alice"
	if d, _ := New(list, false).Process(context.Background(), m); len(d.Findings) != 0 {
		t.Fatal("authenticated submission checked by default")
	}
	if d, _ := New(list, true).Process(context.Background(), m); len(d.Findings) != 1 {
		t.Fatal("check_outbound does not check submissions")
	}
}

func TestNoSourceNoFinding(t *testing.T) {
	for _, p := range []*Plugin{{now: time.Now}, New(nil, false)} {
		if d, err := p.Process(context.Background(), msg("x@evil.test", "From: x@evil.test\r\n")); err != nil || len(d.Findings) != 0 {
			t.Fatal("plugin without a list found something")
		}
	}
}

type fakeSource struct {
	snap *bl.Snapshot
	mu   sync.Mutex
	hits map[uint]int
}

func (f *fakeSource) Snapshot() *bl.Snapshot { return f.snap }
func (f *fakeSource) Hit(id uint, _ time.Time) {
	f.mu.Lock()
	f.hits[id]++
	f.mu.Unlock()
}

func TestHitOncePerEntry(t *testing.T) {
	list := newList(t, bl.Input{Value: "evil.test"})
	src := &fakeSource{snap: list.Snapshot(), hits: map[uint]int{}}
	m := msg("x@evil.test", "From: x@evil.test\r\nReply-To: y@evil.test\r\n")
	d, _ := New(src, false).Process(context.Background(), m)
	if len(d.Findings) != 1 || strings.Count(d.Findings[0].Evidence, "matched") != 3 {
		t.Fatalf("findings %+v", d.Findings)
	}
	if len(src.hits) != 1 {
		t.Fatalf("hits %v", src.hits)
	}
	for _, n := range src.hits {
		if n != 1 {
			t.Fatalf("one message counted %d hits on one entry", n)
		}
	}
}

func TestExpiredEntryStopsMatching(t *testing.T) {
	soon := time.Now().Add(time.Hour)
	list := newList(t, bl.Input{Value: "evil.test", ExpiresAt: &soon})
	p := New(list, false)
	m := msg("x@evil.test", "From: x@evil.test\r\n")
	if d, _ := p.Process(context.Background(), m); len(d.Findings) != 1 {
		t.Fatal("active entry does not match")
	}
	p.now = func() time.Time { return soon.Add(time.Second) }
	if d, _ := p.Process(context.Background(), msg("x@evil.test", "From: x@evil.test\r\n")); len(d.Findings) != 0 {
		t.Fatal("expired entry matches")
	}
}

// counter is a plugin that only counts its calls.
type counter struct {
	name string
	n    atomic.Int32
}

func (c *counter) Info() core.PluginInfo { return core.PluginInfo{Name: c.name} }
func (c *counter) Process(context.Context, *core.Message) (core.Delta, error) {
	c.n.Add(1)
	return core.Delta{}, nil
}

// TestEarlyStop runs the real pipeline: a reject entry stops the message
// after phase cheap, so the network and expensive plugins never run; a
// quarantine entry does not stop it; without allow_blocking nothing is
// blocked at all.
func TestEarlyStop(t *testing.T) {
	list := newList(t, bl.Input{Value: "evil.test"}, bl.Input{Value: "q@grey.test", Action: bl.ActionQuarantine})
	build := func(allowBlocking bool) (*pipeline.Engine, *counter, *counter) {
		net, exp := &counter{name: "rdap"}, &counter{name: "llm"}
		e, err := pipeline.New(config.Policy{Thresholds: config.Thresholds{Tag: 5, Quarantine: 10, Reject: 20}}, []pipeline.Plugin{
			{Config: config.Plugin{Name: "blocklist", Type: "builtin", Phase: "cheap", AllowBlocking: allowBlocking}, Plugin: New(list, false)},
			{Config: config.Plugin{Name: "rdap", Type: "builtin", Phase: "network"}, Plugin: net},
			{Config: config.Plugin{Name: "llm", Type: "grpc", Phase: "expensive"}, Plugin: exp},
		}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return e, net, exp
	}

	e, net, exp := build(true)
	res := e.Process(context.Background(), msg("x@evil.test", "From: x@evil.test\r\n"))
	if res.Verdict.Disposition != core.Reject || res.Verdict.Reason != Rule {
		t.Fatalf("verdict %+v", res.Verdict)
	}
	if net.n.Load() != 0 || exp.n.Load() != 0 {
		t.Fatalf("later phases ran for a rejected sender: network %d, expensive %d", net.n.Load(), exp.n.Load())
	}
	for _, r := range res.Runs[1:] {
		if r.Skipped != pipeline.SkipEarlyStop {
			t.Errorf("run %s: skipped %q", r.Plugin, r.Skipped)
		}
	}

	res = e.Process(context.Background(), msg("a@good.test", "From: a@good.test\r\n"))
	if res.Verdict.Disposition != core.Accept || net.n.Load() != 1 || exp.n.Load() != 1 {
		t.Fatalf("clean sender: %+v, network %d, expensive %d", res.Verdict, net.n.Load(), exp.n.Load())
	}

	res = e.Process(context.Background(), msg("q@grey.test", "From: q@grey.test\r\n"))
	if res.Verdict.Disposition != core.Quarantine || net.n.Load() != 2 {
		t.Fatalf("quarantine entry: %+v, network %d", res.Verdict, net.n.Load())
	}

	e, net, _ = build(false)
	res = e.Process(context.Background(), msg("x@evil.test", "From: x@evil.test\r\n"))
	if res.Verdict.Disposition == core.Reject || res.Verdict.Disposition == core.Quarantine || net.n.Load() != 1 {
		t.Fatalf("without allow_blocking: %+v, network %d", res.Verdict, net.n.Load())
	}
}

func TestInfo(t *testing.T) {
	info := New(nil, false).Info()
	if info.Name != ID || len(info.Rules) != 1 || info.Rules[0].ID != Rule || info.Rules[0].DefaultSeverity != core.SeverityCritical {
		t.Fatalf("info %+v", info)
	}
}
