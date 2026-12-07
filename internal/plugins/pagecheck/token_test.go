package pagecheck

import (
	"testing"
	"time"

	"scalemail/internal/core"
)

func TestRecipientToken(t *testing.T) {
	rcpt := []string{"Trap.Alpha@scalemail.test"}
	yes := []string{
		"https://x.test/c?e=trap.alpha@scalemail.test",
		"https://x.test/c?e=trap.alpha%40scalemail.test",
		"https://x.test/u/trap.alpha/confirm",
		"https://x.test/c?u=dHJhcC5hbHBoYUBzY2FsZW1haWwudGVzdA", // base64url of the address
		"https://x.test/verify/3f2b8c1e-9a7d-4c6b-8e5f-1a2b3c4d5e6f",
		"https://x.test/c?id=9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
		"https://x.test/l/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abc",
		"https://x.test/track?t=Xk9Pq2LmZ7RtYv4WbN8cQd",
	}
	no := []string{
		"https://x.test/login",
		"https://x.test/blog/2026/12/how-to-secure-your-mailbox-in-five-steps",
		"https://x.test/t/8f3c1a9e7b5d4206",
		"https://x.test/reset?token=8f2c",
		"https://x.test/share/Q4_schedule_rev2",
	}
	for _, u := range yes {
		if !recipientToken(u, rcpt) {
			t.Errorf("%s: not seen as recipient-specific", u)
		}
	}
	for _, u := range no {
		if recipientToken(u, rcpt) {
			t.Errorf("%s: seen as recipient-specific", u)
		}
	}
}

func TestSelectSkipsTokenAndUnsubscribe(t *testing.T) {
	m := &core.Message{
		Envelope: core.Envelope{RcptTo: []string{"trap@scalemail.test"}},
		Raw:      []byte("List-Unsubscribe: <https://news.test/u?x=1>\r\n\r\n"),
		Artifacts: []core.Artifact{
			{ID: "a1", Type: core.ArtifactURL, Value: "https://evil.test/login"},
			{ID: "a2", Type: core.ArtifactURL, Value: "https://evil.test/c?e=trap@scalemail.test"},
			{ID: "a3", Type: core.ArtifactURL, Value: "https://news.test/u?x=1"},
			{ID: "a4", Type: core.ArtifactURL, Value: "https://news.test/prefs", Attrs: map[string]string{"text": "Unsubscribe"}},
		},
	}
	l := newListed(nil, nil)
	got, skipped := selectWith(m, l, selectOpts{maxURLs: 5, perHost: 5, skipUnsubscribe: true, skipTokens: true})
	if len(got) != 1 || got[0].url != "https://evil.test/login" || skipped != 1 {
		t.Errorf("selected %+v, token skips %d", got, skipped)
	}
	got, _ = selectWith(m, l, selectOpts{maxURLs: 5, perHost: 5})
	if len(got) != 4 {
		t.Errorf("with both switches off selected %d, want 4", len(got))
	}
}

func TestRateLimit(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	r := newRateLimit(3, func() time.Time { return now })
	for i := range 3 {
		if !r.allow() {
			t.Fatalf("fetch %d refused", i)
		}
	}
	if r.allow() {
		t.Error("fourth fetch in the same instant allowed")
	}
	now = now.Add(20 * time.Second) // one token back
	if !r.allow() || r.allow() {
		t.Error("refill wrong")
	}
	if !newRateLimit(0, time.Now).allow() {
		t.Error("0 must mean no bound")
	}
}

func TestDefaultsSkipAndLimit(t *testing.T) {
	c := DefaultConfig()
	if !c.SkipTokenURLs || !c.SkipUnsubscribe || c.MaxFetchesPerMinute <= 0 || len(c.AllowPrivateCIDRs) != 0 {
		t.Errorf("defaults %+v", c)
	}
}
