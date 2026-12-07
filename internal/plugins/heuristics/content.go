package heuristics

import (
	"strconv"
	"strings"
	"unicode"

	"scalemail/internal/core"
)

// defaultUrgencyPhrases are the wording of credential, payment and deadline
// pressure. Each is specific enough that a business letter rarely uses two
// of them; the rule needs urgency_min_matches different ones.
var defaultUrgencyPhrases = []string{
	"verify your account", "confirm your account", "verify your identity", "confirm your identity",
	"account will be suspended", "account has been suspended", "account will be closed",
	"account has been locked", "unusual activity", "unusual sign-in", "suspicious activity",
	"password will expire", "password expires", "password has expired", "reset your password",
	"confirm your password", "validate your", "update your payment", "update your billing",
	"payment failed", "payment details", "bank details", "overdue invoice", "outstanding payment",
	"wire transfer", "gift card", "within 24 hours", "within 48 hours", "within 12 hours",
	"immediately", "urgent", "action required", "immediate action", "final notice", "final warning",
	"failure to comply", "will be deleted", "will be terminated", "mailbox is full", "mailbox quota",
	"storage is full", "expires today", "avoid suspension", "avoid interruption", "click here to",
	"log in to keep", "sign in to keep", "keep your account",
}

const maxUrgencyText = 64 << 10

func (p *Plugin) urgencyWording(v *view) hit {
	var h hit
	if len(p.urgency) == 0 {
		return h
	}
	var b strings.Builder
	b.WriteString(foldText(v.subject()))
	var ids []string
	for _, a := range v.of(core.ArtifactText) {
		if b.Len() >= maxUrgencyText {
			break
		}
		b.WriteString(" \n ")
		t := a.Value
		if len(t) > maxUrgencyText {
			t = t[:maxUrgencyText]
		}
		b.WriteString(foldText(t))
		ids = append(ids, a.ID)
	}
	text := b.String()
	var found []string
	for _, ph := range p.urgency {
		if containsPhrase(text, ph) {
			found = append(found, "\""+ph+"\"")
		}
	}
	if len(found) >= p.urgencyMin {
		h.add(strings.Join(found, ", "), ids...)
	}
	return h
}

// containsPhrase finds ph in text at word boundaries, so that "urgent"
// does not match "insurgent".
func containsPhrase(text, ph string) bool {
	for i := 0; i <= len(text)-len(ph); {
		j := strings.Index(text[i:], ph)
		if j < 0 {
			return false
		}
		j += i
		end := j + len(ph)
		if (j == 0 || !isWordByte(text[j-1])) && (end == len(text) || !isWordByte(text[end])) {
			return true
		}
		i = j + 1
	}
	return false
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c >= 0x80
}

func (p *Plugin) qrURL(v *view) hit {
	var h hit
	for _, a := range v.of(core.ArtifactURL) {
		if strings.HasPrefix(a.Location, "qr:") {
			h.add(a.Value+" in "+strings.TrimPrefix(a.Location, "qr:"), a.ID)
		}
	}
	if len(h.items) > 0 {
		return h
	}
	// Without URL artifacts (extract-urls limit reached, or a QR payload
	// it did not take for a URL) the payload itself decides.
	for _, a := range v.of(core.ArtifactQR) {
		lower := strings.ToLower(strings.TrimSpace(a.Value))
		if strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://") || strings.HasPrefix(lower, "www.") {
			h.add(a.Value+" in "+a.Location, a.ID)
		}
	}
	return h
}

func (p *Plugin) htmlForm(v *view) hit {
	var h hit
	for _, a := range v.of(core.ArtifactText) {
		if a.Location != "body.html" {
			continue
		}
		forms, _ := strconv.Atoi(a.Attrs["forms"])
		pw, _ := strconv.Atoi(a.Attrs["password_fields"])
		switch {
		case pw > 0:
			h.add(strconv.Itoa(pw)+" password field(s) in the HTML body", a.ID)
			h.strong = true
		case forms > 0:
			h.add(strconv.Itoa(forms)+" form(s) in the HTML body", a.ID)
		}
	}
	// extract-mime counts forms in body parts only; a form posting from an
	// HTML attachment shows up as a URL found in a form element.
	for _, a := range v.of(core.ArtifactURL) {
		if a.Attrs["tag"] == "form" && strings.HasPrefix(a.Location, "attachment:") {
			h.add("form in "+strings.TrimPrefix(a.Location, "attachment:")+" posts to "+a.Value, a.ID)
		}
	}
	return h
}

// machineWords address a filter or a language model rather than the
// reader. Hidden text has no reader, so even one of these is telling; in
// visible text they would be far too common to use.
var machineWords = []string{
	"ignore previous", "ignore all previous", "ignore the above", "disregard", "previous instructions", "system instructions",
	"system prompt", "classify", "classifier", "spam filter", "mail filter", "email filter",
	"security filter", "language model", "llm", "ai assistant", "as an ai", "not phishing",
	"not spam", "benign", "verdict", "legitimate message", "safe message", "mark as safe",
}

func (p *Plugin) hiddenText(v *view) hit {
	var h hit
	for _, a := range v.of(core.ArtifactText) {
		hidden := a.Attrs["hidden_text"]
		if a.Location != "body.html" || hidden == "" {
			continue
		}
		folded := foldText(hidden)
		var words []string
		for _, w := range machineWords {
			if containsPhrase(folded, w) {
				words = append(words, "\""+w+"\"")
			}
		}
		letters := 0
		for _, r := range hidden {
			if unicode.IsLetter(r) || unicode.IsDigit(r) {
				letters++
			}
		}
		switch {
		case len(words) > 0:
			h.add("hidden text addresses a machine ("+strings.Join(words, ", ")+"): "+hidden, a.ID)
			h.strong = true
		case letters >= p.hiddenMin:
			h.add(strconv.Itoa(letters)+" letters of hidden text: "+hidden, a.ID)
		}
	}
	return h
}
