package heuristics

import (
	"regexp"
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

// accountKinds are the topics, each a set of phrases matched on folded text
// (foldText: lower case, look-alike letters made Latin, zero-width
// characters gone). English only. The phrases name the action, not a word:
// "password" alone, in a footer or a newsletter about security, is no
// account mail.
var accountKinds = []struct {
	kind string
	re   *regexp.Regexp
}{
	{"reset", regexp.MustCompile(`\breset (?:of )?(?:your |the )?(?:[a-z0-9-]+ ){0,3}password\b|\bpassword reset\b|\breset link\b|\bforgot (?:your |the )?password\b|\breset your (?:account|credentials|login)\b`)},
	{"signin", regexp.MustCompile(`\bnew (?:sign-?in|login|log-in)\b|\bnew device (?:sign-?in|login|log-in|signed)\b|\b(?:on|from) a new device\b|\bsign-?in (?:attempt|alert|activity|notification|from)\b|\blog-?in (?:attempt|alert|notification)\b|\b(?:unusual|suspicious|unrecogni[sz]ed) (?:sign-?in|login|log-in|activity)\b|\bsomeone (?:is |has )?(?:signed|signing|logged|logging) in(?:to)?\b|\bsigned in to your\b`)},
	{"code", regexp.MustCompile(`\b(?:one-time|verification|security|sign-?in|login|confirmation|authentication|access) (?:pass)?code\b|\bone-time password\b|\botp\b`)},
	{"expiry", regexp.MustCompile(`\bpassword (?:of|for|on) (?:[a-z0-9.-]+ ){0,3}(?:will expire|is about to expire|expires|is expiring|has expired)\b|\bpassword (?:will |is about to |is going to )?expires?\b|\bpassword (?:has )?expired\b|\bpassword expiry\b|\bpassword expiration\b`)},
	{"verify", regexp.MustCompile(`\b(?:verify|confirm|validate|re-?activate) (?:your |the )?(?:new )?(?:[a-z0-9-]+ )?(?:account|identity|e-?mail address|e-?mail|mailbox|login|credentials)\b`)},
	{"suspension", regexp.MustCompile(`\baccount (?:has been |will be |is |was )?(?:temporarily )?(?:suspended|locked|disabled|deactivated|closed|on hold|restricted|blocked)\b|\b(?:suspend|lock|disable|deactivate|close|block)(?:ed)? your (?:[a-z0-9-]+ )?account\b`)},
	{"bank-change", regexp.MustCompile(`\b(?:bank|banking|account|payment|remittance) (?:details|information|info|account) (?:have |has )?(?:been )?(?:changed|updated)\b|\b(?:new|changed|updated) (?:bank|banking) (?:details|account|information|info)\b|\bchange (?:of|in|to) (?:our |the )?(?:bank|banking) (?:details|account)\b|\bnew iban\b|\bupdate (?:our|the|your records with our) (?:bank|banking|payment) (?:details|information)\b`)},
	{"payment", regexp.MustCompile(`\bupdate (?:your )?(?:payment|billing|card)(?: details| method| information| info)?\b|\bpayment (?:has )?(?:failed|was declined|declined)\b|\b(?:payment )?card (?:[a-z0-9-]+ ){0,3}(?:expires|has expired|is expiring|expiring)\b|\badd a new card\b`)},
}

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
	match := func(s string, fn func(kind string, at int)) {
		for _, k := range accountKinds {
			if loc := k.re.FindStringIndex(s); loc != nil {
				fn(k.kind, loc[0])
			}
		}
	}
	strong := false
	match(foldText(v.subject()), func(k string, _ int) { add(k); strong = true })

	var phrases []string // distinct kinds seen in the bodies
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
		t = foldText(t)
		lead := leadEnd(t, topicLead)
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
