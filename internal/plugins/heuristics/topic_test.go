package heuristics

import (
	"context"
	"strings"
	"testing"

	"scalemail/internal/core"
)

// topicOf runs the plugin and returns the account-topic annotation.
func topicOf(t *testing.T, p *Plugin, m *core.Message) string {
	t.Helper()
	d, err := p.Process(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	return d.Annotations[AnnotationAccountTopic]
}

// filler is ordinary newsletter prose, long enough to push what follows out
// of a body's opening (topicLead letters).
var filler = strings.Repeat("Our team spent the autumn on faster builds and a calmer release process for everyone. ", 12)

func TestAccountTopic(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		want string
	}{
		// Firing: subject, opening of the body, two phrases further down.
		{"vendor reset subject", htmlMsg("Subject: Reset your Partner Cloud password", `<p>Someone asked to reset the password of your account.</p>`), "reset"},
		{"internal reset subject", htmlMsg("Subject: Password reset requested", `<p>Hello</p>`), "reset"},
		{"sign-in notice with code", htmlMsg("Subject: New sign-in to your Partner Cloud account",
			`<p>We noticed a new sign-in.</p><p>Your one-time verification code is <b>482913</b>.</p>`), "signin,code"},
		{"expiry", plain("Subject: Your password expires in 7 days", "Change it on the portal."), "expiry"},
		{"expiry in the body", plain("Subject: IT notice", "The password of your account will expire on Friday. Change it before then."), "expiry"},
		{"code only", plain("Subject: Your sign-in code", "Use 730114 to sign in."), "code"},
		{"verify e-mail", htmlMsg("Subject: Confirm your new e-mail address", `<p>Please confirm it.</p>`), "verify"},
		{"verify account in body", plain("Subject: Important", "Please verify your account within 24 hours or it will be closed."), "verify"},
		{"suspension", plain("Subject: Notice", "Your account has been suspended because of unusual activity."), "signin,suspension"},
		{"bank change in invoice text", plain("Subject: Invoice 2026-1207",
			"Dear Alice,\n\nplease find attached invoice 2026-1207.\n\nPlease note that our bank details have changed. Use only the new account below."), "bank-change"},
		{"new IBAN", plain("Subject: Remittance", "From this month please pay to our new IBAN DE00 0000."), "bank-change"},
		{"card expiry", plain("Subject: Your payment card expires at the end of the month", "Add a new card in the billing settings."), "payment"},
		{"payment failed", plain("Subject: Payment failed", "We could not charge your card."), "payment"},
		{"Cyrillic look-alikes", plain("Subject: Rеset yоur pаssword", "Click below."), "reset"},
		{"zero-width inside the word", plain("Subject: Pass​word reset", "Click below."), "reset"},
		{"two phrases after the opening", plain("Subject: December news", filler+"\nForgot your password? Use the reset link on the sign-in page. Your account will be suspended if unused."), "reset,suspension"},

		// Near misses.
		{"newsletter footer mentions a reset once", plain("Subject: December news", filler+"\nForgot your password? You can change it in your profile."), ""},
		{"word password alone", plain("Subject: Five tips for a stronger password", "Use a password manager and long passphrases."), ""},
		{"bank details unchanged", plain("Subject: Invoice 2026-1207", "Bank details (unchanged):\n\n  Bank: Example Bank AG\n  IBAN: DE00"), ""},
		{"shared document", htmlMsg("Subject: Q4 budget document shared with you", `<p>Review it and confirm your department figures by Friday.</p>`), ""},
		{"thread reply", plain("Subject: Re: Q4 delivery schedule", "Sorry for the delay. The updated schedule is in the document below."), ""},
		{"router reset", plain("Subject: Office network", "We reset the router last night; the Wi-Fi password is on the board."), ""},
		{"meeting about a new device", plain("Subject: Lab equipment", "The new device for the lab arrives Monday."), ""},
	}
	p := newLab(t)
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := topicOf(t, p, prepare(t, c.raw)); got != c.want {
				t.Errorf("topic %q, want %q", got, c.want)
			}
		})
	}
}

// Text from a readable attachment (a PDF invoice) is not what the message
// says to the reader.
func TestAccountTopicIgnoresAttachmentText(t *testing.T) {
	m := prepare(t, plain("Subject: Invoice", "Invoice attached."))
	m.Artifacts = append(m.Artifacts, core.Artifact{ID: "x1", Type: core.ArtifactText, Location: "attachment:inv.pdf",
		Value: "Our bank details have changed. New IBAN DE00."})
	if got := topicOf(t, newLab(t), m); got != "" {
		t.Errorf("topic %q from attachment text", got)
	}
}
