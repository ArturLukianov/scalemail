package llm

import (
	"context"
	"sync/atomic"
	"testing"
	"time"
)

// pricey answers benign and reports 1000 tokens costing 0.01 USD a call.
type pricey struct{ calls atomic.Int32 }

func (b *pricey) Name() string  { return "pricey" }
func (b *pricey) Model() string { return "pricey-1" }
func (b *pricey) Complete(context.Context, Request) (Completion, error) {
	b.calls.Add(1)
	return Completion{Content: `{"verdict":"benign","confidence":0.5,"reasons":[]}`, TokensIn: 900, TokensOut: 100}, nil
}
func (b *pricey) Cost(Completion) float64 { return 0.01 }

func TestDailyLimitFailsOpenUntilNextDay(t *testing.T) {
	cfg := testConfig()
	cfg.Cache.Entries = 0 // every message is a new call
	cfg.DailyLimit = DailyLimit{USD: 0.025}
	b := &pricey{}
	p := newTestPlugin(t, cfg, b)
	now := time.Date(2026, 12, 7, 23, 0, 0, 0, time.UTC)
	p.spend.now = func() time.Time { return now }

	run := func(i int) map[string]string {
		t.Helper()
		m := mail{from: "x@evil.test", subject: "message " + itoa(i), plain: []string{"text " + itoa(i)}}.message("m" + itoa(i))
		d, err := p.Process(context.Background(), m)
		if err != nil {
			t.Fatalf("message %d: %v (the limit must fail open, not error)", i, err)
		}
		return d.Annotations
	}
	for i := range 3 { // 0.01, 0.02, 0.03: the third call crosses the cap
		if a := run(i); a["llm.skipped"] != "" {
			t.Fatalf("call %d skipped: %v", i, a)
		}
	}
	if a := run(3); a["llm.skipped"] != "daily limit" {
		t.Errorf("after the cap: %v", a)
	}
	if n := b.calls.Load(); n != 3 {
		t.Errorf("%d model calls, want 3", n)
	}
	now = now.Add(2 * time.Hour) // next UTC day
	if a := run(4); a["llm.skipped"] != "" || b.calls.Load() != 4 {
		t.Errorf("next day still limited: %v", a)
	}
}

func TestDailyLimitTokensAndOff(t *testing.T) {
	g := newSpendGuard(DailyLimit{Tokens: 1500}, time.Now)
	g.add(1000, 0)
	if g.exhausted() {
		t.Error("exhausted below the token cap")
	}
	g.add(1000, 0)
	if !g.exhausted() {
		t.Error("not exhausted above the token cap")
	}
	if newSpendGuard(DailyLimit{}, time.Now).exhausted() {
		t.Error("no limit must never be exhausted")
	}
	cfg := testConfig()
	cfg.DailyLimit.USD = -1
	if err := cfg.validate(); err == nil {
		t.Error("negative limit accepted")
	}
}
