package llm

import (
	"sync"
	"time"
)

// DailyLimit caps what the plugin spends per UTC day across all messages.
// Once a cap is reached the model is not called until the next day: the
// message goes on without the LLM (fail open), with the annotation
// llm.skipped = "daily limit". Zero means no cap. The count lives in
// memory, so a restart starts the day again; the cap is a guard against a
// spam flood emptying a prepaid account, not exact accounting.
type DailyLimit struct {
	USD    float64 `yaml:"usd"`
	Tokens int     `yaml:"tokens"` // input plus output
}

type spendGuard struct {
	limit DailyLimit
	now   func() time.Time

	mu     sync.Mutex
	day    string
	usd    float64
	tokens int
}

func newSpendGuard(l DailyLimit, now func() time.Time) *spendGuard {
	if l.USD <= 0 && l.Tokens <= 0 {
		return nil
	}
	return &spendGuard{limit: l, now: now}
}

func (g *spendGuard) roll() {
	if d := g.now().UTC().Format("2006-01-02"); d != g.day {
		g.day, g.usd, g.tokens = d, 0, 0
	}
}

// exhausted reports whether today's cap is reached; nil never is.
func (g *spendGuard) exhausted() bool {
	if g == nil {
		return false
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.roll()
	return (g.limit.USD > 0 && g.usd >= g.limit.USD) || (g.limit.Tokens > 0 && g.tokens >= g.limit.Tokens)
}

func (g *spendGuard) add(tokens int, usd float64) {
	if g == nil {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	g.roll()
	g.tokens += tokens
	g.usd += usd
}
