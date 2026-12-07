package pipeline

import (
	"context"
	"testing"

	"scalemail/internal/config"
	"scalemail/internal/core"
)

func TestTrapAnnotation(t *testing.T) {
	p := policy
	p.TrapRecipients = []string{"@corp.test", "!dmarc@corp.test", "spamtrap@other.test"}
	sawTrap := ""
	probe := &fake{fn: func(m *core.Message) core.Delta {
		sawTrap = m.Annotations[TrapAnnotation]
		return core.Delta{}
	}}
	gated := &fake{delta: core.Delta{Findings: []core.Finding{{RuleID: "HEUR-TRAP", Severity: core.SeverityNotice}}}}
	e, err := New(p, []Plugin{
		entry("probe", "cheap", probe),
		entry("gated", "cheap", gated, func(c *config.Plugin) { c.When = `annotations["trap"] == "true"` }),
	}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	tests := []struct {
		name string
		rcpt []string
		auth string
		want bool
	}{
		{"domain", []string{"x@corp.test"}, "", true},
		{"case", []string{"X@CORP.TEST", "SpamTrap@other.test"}, "", true},
		{"one real recipient", []string{"x@corp.test", "bob@partner.test"}, "", false},
		{"excluded", []string{"dmarc@corp.test"}, "", false},
		{"excluded among traps", []string{"x@corp.test", "dmarc@corp.test"}, "", false},
		{"no recipients", nil, "", false},
		{"outbound", []string{"x@corp.test"}, "alice@corp.test", false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &core.Message{Envelope: core.Envelope{RcptTo: tt.rcpt, AuthUser: tt.auth}}
			r := e.Process(context.Background(), m)
			got := r.Message.Annotations[TrapAnnotation] == "true"
			if got != tt.want || (sawTrap == "true") != tt.want {
				t.Errorf("trap %v (plugin saw %q), want %v", got, sawTrap, tt.want)
			}
			if fired := len(r.Message.Findings) > 0; fired != tt.want {
				t.Errorf("when expression on trap: fired %v, want %v", fired, tt.want)
			}
		})
	}
}

// No plugin, built-in or remote, can set or clear the trap annotation.
func TestTrapAnnotationReserved(t *testing.T) {
	for _, remote := range []bool{false, true} {
		forger := &fake{delta: core.Delta{Annotations: map[string]string{TrapAnnotation: "true"}}}
		mod := func(c *config.Plugin) {
			if remote {
				c.Type = "grpc"
				c.Address = "x:1"
			}
		}
		e := mustEngine(t, entry("forger", "cheap", forger, mod))
		r := e.Process(context.Background(), &core.Message{Envelope: core.Envelope{RcptTo: []string{"a@corp.test"}}})
		if _, ok := r.Message.Annotations[TrapAnnotation]; ok {
			t.Errorf("remote=%v: a plugin set trap", remote)
		}
	}
	p := policy
	p.TrapRecipients = []string{"@corp.test"}
	clearer := &fake{delta: core.Delta{Annotations: map[string]string{TrapAnnotation: ""}}}
	e, err := New(p, []Plugin{entry("clearer", "cheap", clearer)}, quiet())
	if err != nil {
		t.Fatal(err)
	}
	r := e.Process(context.Background(), &core.Message{Envelope: core.Envelope{RcptTo: []string{"a@corp.test"}}})
	if r.Message.Annotations[TrapAnnotation] != "true" {
		t.Error("a plugin cleared trap")
	}
}
