package heuristics

import (
	"slices"
	"strings"
	"unicode"

	"scalemail/internal/core"
)

// AnnotationAccountTopic says that a message is account mail: a password
// reset, a sign-in notice, a one-time code, a password expiry, an account
// verification or suspension, or a change of bank or payment details. It is
// a fact, not a finding: it scores nothing and exists so that a `when`
// expression can send such mail to the LLM even when no rule fired (see
// lab/gateway.yaml). The value lists the kinds found, e.g. "reset,code".
//
// Real account mail and its imitations read the same, so this says nothing
// about which one a message is; that is the model's job, with the
// authentication results and the link domains next to the text.
const AnnotationAccountTopic = "topic.account"

// The topics are in the packs (packs.go): each pack has a pattern per kind,
// matched on text folded for that pack. In every language the patterns name
// the action, not a word: "password" ("пароль", "密码") alone, in a footer
// or a newsletter about security, is no account mail.

// topicLead is how much of a body counts as its opening, in letters. The
// topic of a mail is in the subject or the first lines; a phrase further
// down counts only together with a second, different one.
const topicLead = 600

// accountTopic returns the kinds of account mail the message is about, or
// "". It fires on a phrase in the subject, a phrase in the opening of a body
// part, or two different phrases anywhere in the text.
func accountTopic(v *view) string {
	var kinds []string
	add := func(k string) {
		if !slices.Contains(kinds, k) {
			kinds = append(kinds, k)
		}
	}
	strong := false
	var phrases []string // distinct kinds seen in the bodies
	for _, pk := range packs {
		match := func(s string, fn func(kind string, at int)) {
			for i := range pk.topics {
				if loc := pk.topics[i].find(s); loc != nil {
					fn(pk.topics[i].kind, loc[0])
				}
			}
		}
		match(pk.fold(v.subject()), func(k string, _ int) { add(k); strong = true })
		for _, a := range v.of(core.ArtifactText) {
			// Readable attachments (a PDF invoice) are not what the message
			// says to the reader; only body parts count.
			if !strings.HasPrefix(a.Location, "body.") {
				continue
			}
			t := a.Value
			if len(t) > maxUrgencyText {
				t = t[:maxUrgencyText]
			}
			t = pk.fold(t)
			lead := leadEnd(t, pk.lead)
			match(t, func(k string, at int) {
				if at < lead {
					add(k)
					strong = true
				}
				if !slices.Contains(phrases, k) {
					phrases = append(phrases, k)
				}
			})
		}
	}
	if !strong && len(phrases) >= 2 {
		for _, k := range phrases {
			add(k)
		}
	}
	return strings.Join(kinds, ",")
}

// leadEnd is the byte offset in s after n letters.
func leadEnd(s string, n int) int {
	for i, r := range s {
		if unicode.IsLetter(r) {
			n--
			if n < 0 {
				return i
			}
		}
	}
	return len(s)
}
