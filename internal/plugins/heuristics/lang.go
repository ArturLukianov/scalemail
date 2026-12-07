package heuristics

import (
	"strings"

	"scalemail/internal/core"
	"scalemail/internal/textlang"
)

// Language annotations, facts without a score like topic.account:
//
//	lang.script   dominant script of the visible text (latin, cyrillic, han,
//	              kana, hangul, arabic, hebrew, greek, devanagari, thai,
//	              other) or mixed; absent for a text of a few letters
//	lang.guess    en, ru, uk, zh, ja, ko, de, fr or es when the detector is
//	              sure enough; absent otherwise
//	lang.covered  "true" when every language of the text has a phrase pack,
//	              "false" when some part is in a language without one (or in
//	              an unknown language, given enough text to tell); absent
//	              when the text is too short to say
//
// lang.covered is what the recommended LLM gate reads: wording rules and
// the account topic are blind to a language without a pack, so such mail
// goes to the model when it carries a link, a QR code or an attachment.
// The pipeline lets only built-in plugins set lang.*, so a remote plugin
// cannot mark a message covered to keep it from the model.
const (
	AnnotationLangScript  = "lang.script"
	AnnotationLangGuess   = "lang.guess"
	AnnotationLangCovered = "lang.covered"
)

// unknownLongLetters is how many letters a part needs for "no guess" to
// mean "a language we do not know" rather than "too short to tell".
const unknownLongLetters = 200

// languageAnnotations runs the detector on the subject and the body text
// (not attachments: a PDF in another language is not what the mail says,
// and not hidden text, which nobody reads).
func languageAnnotations(v *view) map[string]string {
	var b strings.Builder
	b.WriteString(v.subject())
	for _, a := range v.of(core.ArtifactText) {
		if strings.HasPrefix(a.Location, "body.") && a.Attrs["calendar"] != "true" {
			b.WriteString("\n")
			b.WriteString(a.Value)
		}
	}
	r := textlang.Detect(b.String())
	out := map[string]string{}
	if r.Script != "" {
		out[AnnotationLangScript] = r.Script
	}
	if r.Guess != "" {
		out[AnnotationLangGuess] = r.Guess
	}
	if c := covered(r); c != "" {
		out[AnnotationLangCovered] = c
	}
	return out
}

// covered is "true", "false" or "" (cannot tell) for a detector result.
func covered(r textlang.Result) string {
	known := false
	for _, p := range r.Parts {
		switch {
		case p.Guess != "" && packFor(p.Guess) != nil:
			known = true
		case p.Guess != "":
			return "false" // a language we recognise and have no pack for
		case p.Script != textlang.Latin && p.Script != textlang.Cyrillic && p.Script != textlang.Han:
			return "false" // a script no pack reads
		case p.Letters >= unknownLongLetters:
			return "false" // enough text to tell, and it is none of ours
		}
	}
	if known {
		return "true"
	}
	return ""
}
