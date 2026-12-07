package heuristics

import (
	"strconv"
	"strings"
	"unicode"

	"scalemail/internal/core"
)

const maxUrgencyText = 64 << 10

// urgencyWording counts the pressure phrases of every pack in the subject
// and the text artifacts. Phrases of different languages add up: a mail
// that switches language halfway is not less pressing.
func (p *Plugin) urgencyWording(v *view) hit {
	var h hit
	var found, ids []string
	for _, pk := range packs {
		text, tids := v.joined(pk)
		found = append(found, p.urgencyIn(pk, text)...)
		ids = append(ids, tids...)
	}
	if len(found) >= p.urgencyMin {
		h.add(strings.Join(found, ", "), ids...)
	}
	return h
}

// urgencyIn lists the pressure phrases of one pack found in text folded for
// it, quoted. For English the phrases are the urgency_phrases setting.
func (p *Plugin) urgencyIn(pk *pack, text string) []string {
	phrases := pk.urgency
	if pk == packEN {
		phrases = p.urgency
	}
	var found []string
	for _, ph := range phrases {
		if pk.matchLiteral(text, ph) {
			found = append(found, "\""+ph+"\"")
		}
	}
	for i := range pk.urgencyRe {
		if m := pk.urgencyRe[i].findString(text); m != "" {
			found = append(found, "\""+m+"\"")
		}
	}
	return found
}

// joined is the subject and the text artifacts folded for a pack and joined,
// up to maxUrgencyText, with the IDs of the artifacts it took. Cached per
// fold for the rules of one message.
func (v *view) joined(pk *pack) (string, []string) {
	if j, ok := v.joinedCache[pk.foldID]; ok {
		return j.text, j.ids
	}
	var b strings.Builder
	b.WriteString(pk.fold(v.subject()))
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
		b.WriteString(pk.fold(t))
		ids = append(ids, a.ID)
	}
	if v.joinedCache == nil {
		v.joinedCache = map[string]joinedText{}
	}
	v.joinedCache[pk.foldID] = joinedText{b.String(), ids}
	return b.String(), ids
}

type joinedText struct {
	text string
	ids  []string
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

func (p *Plugin) hiddenText(v *view) hit {
	var h hit
	for _, a := range v.of(core.ArtifactText) {
		hidden := a.Attrs["hidden_text"]
		if a.Location != "body.html" || hidden == "" {
			continue
		}
		var words []string
		for _, pk := range packs {
			folded := pk.fold(hidden)
			for _, w := range pk.machineWords {
				if pk.matchLiteral(folded, w) {
					words = append(words, "\""+w+"\"")
				}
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
