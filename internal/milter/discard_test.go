package milter

import (
	"context"
	"testing"

	"github.com/d--j/go-milter"

	"scalemail/internal/core"
)

// discardProbe accepts every message with reports.discard set.
type discardProbe struct{}

func (discardProbe) Process(_ context.Context, m *core.Message) *core.Result {
	m.Annotations = map[string]string{DiscardAnnotation: "true"}
	return &core.Result{Message: m, Verdict: core.Verdict{Disposition: core.Accept}}
}

// Report mail with posture.reports.deliver: false: accepted, not delivered.
func TestDiscardAnnotation(t *testing.T) {
	h := start(t, discardProbe{})
	o := h.send(t, mail{headers: basic(), body: "body\r\n"})
	if o.act.Type != milter.ActionDiscard {
		t.Errorf("action %s, want discard", o.act)
	}
	if h.rec.last(t).Verdict.Disposition != core.Accept {
		t.Error("not recorded as accepted")
	}
}
