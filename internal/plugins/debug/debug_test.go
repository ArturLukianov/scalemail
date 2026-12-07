package debug

import (
	"context"
	"testing"

	"scalemail/internal/core"
	"scalemail/internal/plugins"
)

func decoder(s settings) func(any) error {
	return func(into any) error { *into.(*settings) = s; return nil }
}

func TestRefusesWithoutAcknowledgement(t *testing.T) {
	if _, err := plugins.New(ID, func(any) error { return nil }); err == nil {
		t.Fatal("loaded without i_know_this_is_for_testing")
	}
	if _, err := plugins.New(ID, decoder(settings{IKnowThisIsForTesting: true})); err != nil {
		t.Fatal(err)
	}
}

func TestProcess(t *testing.T) {
	p, _ := New(decoder(settings{IKnowThisIsForTesting: true}))
	tests := []struct {
		name    string
		headers string
		score   int
		action  core.Action
		none    bool
	}{
		{"no headers", "", 0, 0, true},
		{"score", "X-Lab-Score: 12\r\n", 12, core.ActionNone, false},
		{"reject only", "X-Lab-Action: Reject\r\n", 0, core.ActionReject, false},
		{"quarantine and score", "X-Lab-Score: 3\r\nX-Lab-Action: quarantine\r\n", 3, core.ActionQuarantine, false},
		{"garbage", "X-Lab-Score: lots\r\nX-Lab-Action: explode\r\n", 0, 0, true},
	}
	if _, err := p.Process(context.Background(), &core.Message{Raw: []byte("X-Lab-Action: error\r\n\r\n")}); err == nil {
		t.Error("X-Lab-Action: error did not fail")
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := &core.Message{Raw: []byte("From: a@b.test\r\n" + tt.headers + "Subject: x\r\n\r\nbody\r\n")}
			d, err := p.Process(context.Background(), m)
			if err != nil {
				t.Fatal(err)
			}
			if tt.none {
				if len(d.Findings) != 0 {
					t.Errorf("findings %+v, want none", d.Findings)
				}
				return
			}
			if len(d.Findings) != 1 {
				t.Fatalf("findings %+v", d.Findings)
			}
			f := d.Findings[0]
			if f.EffectiveScore() != tt.score || f.Action != tt.action || f.RuleID != RuleID {
				t.Errorf("finding %+v, want score %d action %d", f, tt.score, tt.action)
			}
		})
	}
}
