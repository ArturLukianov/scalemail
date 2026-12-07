package quarantine

import (
	"context"
	"errors"
	"testing"
	"time"

	"scalemail/internal/core"
	"scalemail/internal/store"
)

// A release goes to the original envelope recipients only, and for inbound
// mail only when they are local: the release path (Postfix port 10025,
// which permits relaying for the gateway's address) must never turn the
// host into a relay for held spam.
func TestReleaseNeverRelaysInbound(t *testing.T) {
	q, db, smtpd := setup(t)
	q.opts.LocalDomains = []string{"corp.test"}
	ctx := context.Background()

	hold(t, q, "local", "alice@corp.test", "bob@Sales.Corp.Test")
	if err := q.Release(ctx, "local"); err != nil {
		t.Fatalf("local recipients: %v", err)
	}
	hold(t, q, "foreign", "alice@corp.test", "victim@elsewhere.test")
	if err := q.Release(ctx, "foreign"); !errors.Is(err, ErrConflict) {
		t.Errorf("inbound to an outside recipient: %v, want ErrConflict", err)
	}
	if s := state(t, db, "foreign"); s != store.StateHeld {
		t.Errorf("state %s, want held", s)
	}
	hold(t, q, "lookalike", "x@evilcorp.test")
	if err := q.Release(ctx, "lookalike"); !errors.Is(err, ErrConflict) {
		t.Errorf("suffix without a dot accepted: %v", err)
	}

	// A logged-in user's own outgoing mail may go outside.
	out := &core.Message{ID: "out", ReceivedAt: time.Now(), Raw: []byte(testRaw), Direction: core.Outbound,
		Envelope: core.Envelope{MailFrom: "alice@corp.test", RcptTo: []string{"partner@elsewhere.test"}, AuthUser: "alice@corp.test"}}
	if err := q.Hold(ctx, out); err != nil {
		t.Fatal(err)
	}
	if err := q.Release(ctx, "out"); err != nil {
		t.Errorf("outbound release: %v", err)
	}

	ds := smtpd.Deliveries()
	if len(ds) != 2 {
		t.Fatalf("%d deliveries, want 2", len(ds))
	}
	for _, d := range ds {
		for _, r := range d.To {
			if r == "victim@elsewhere.test" || r == "x@evilcorp.test" {
				t.Errorf("relayed to %s", r)
			}
		}
	}
}
