package heuristics

import "regexp"

// The English pack: the phrase lists and patterns of the rules as they were
// before packs existed, unchanged.
var packEN = &pack{
	lang:   "en",
	fold:   foldText,
	foldID: "en",
	lead:   topicLead,
	// The plugin uses the urgency_phrases setting, whose default is this.
	urgency: defaultUrgencyPhrases,
	topics: []topicPat{
		{"reset", pat{re: regexp.MustCompile(`\breset (?:of )?(?:your |the )?(?:[a-z0-9-]+ ){0,3}password\b|\bpassword reset\b|\breset link\b|\bforgot (?:your |the )?password\b|\breset your (?:account|credentials|login)\b`)}},
		{"signin", pat{re: regexp.MustCompile(`\bnew (?:sign-?in|login|log-in)\b|\bnew device (?:sign-?in|login|log-in|signed)\b|\b(?:on|from) a new device\b|\bsign-?in (?:attempt|alert|activity|notification|from)\b|\blog-?in (?:attempt|alert|notification)\b|\b(?:unusual|suspicious|unrecogni[sz]ed) (?:sign-?in|login|log-in|activity)\b|\bsomeone (?:is |has )?(?:signed|signing|logged|logging) in(?:to)?\b|\bsigned in to your\b`)}},
		{"code", pat{re: regexp.MustCompile(`\b(?:one-time|verification|security|sign-?in|login|confirmation|authentication|access) (?:pass)?code\b|\bone-time password\b|\botp\b`)}},
		{"expiry", pat{re: regexp.MustCompile(`\bpassword (?:of|for|on) (?:[a-z0-9.-]+ ){0,3}(?:will expire|is about to expire|expires|is expiring|has expired)\b|\bpassword (?:will |is about to |is going to )?expires?\b|\bpassword (?:has )?expired\b|\bpassword expiry\b|\bpassword expiration\b`)}},
		{"verify", pat{re: regexp.MustCompile(`\b(?:verify|confirm|validate|re-?activate) (?:your |the )?(?:new )?(?:[a-z0-9-]+ )?(?:account|identity|e-?mail address|e-?mail|mailbox|login|credentials)\b`)}},
		{"suspension", pat{re: regexp.MustCompile(`\baccount (?:has been |will be |is |was )?(?:temporarily )?(?:suspended|locked|disabled|deactivated|closed|on hold|restricted|blocked)\b|\b(?:suspend|lock|disable|deactivate|close|block)(?:ed)? your (?:[a-z0-9-]+ )?account\b`)}},
		{"bank-change", pat{re: regexp.MustCompile(`\b(?:bank|banking|account|payment|remittance) (?:details|information|info|account) (?:have |has )?(?:been )?(?:changed|updated)\b|\b(?:new|changed|updated) (?:bank|banking) (?:details|account|information|info)\b|\bchange (?:of|in|to) (?:our |the )?(?:bank|banking) (?:details|account)\b|\bnew iban\b|\bupdate (?:our|the|your records with our) (?:bank|banking|payment) (?:details|information)\b`)}},
		{"payment", pat{re: regexp.MustCompile(`\bupdate (?:your )?(?:payment|billing|card)(?: details| method| information| info)?\b|\bpayment (?:has )?(?:failed|was declined|declined)\b|\b(?:payment )?card (?:[a-z0-9-]+ ){0,3}(?:expires|has expired|is expiring|expiring)\b|\badd a new card\b`)}},
	},
	runDialog:  re(runDialog),
	pasteKeys:  re(pasteKeys),
	terminal:   re(terminal),
	humanCheck: re(humanCheck),
	amount:     re(amountRe),
	charge:     re(chargeRe),
	call:       re(callRe),
	cancel:     re(cancelRe),

	archivePassword: passwordRe,
	passwordOK:      func(s string) bool { return !stopWord[s] },
	machineWords:    machineWords,
}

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

// machineWords address a filter or a language model rather than the
// reader. Hidden text has no reader, so even one of these is telling; in
// visible text they would be far too common to use.
var machineWords = []string{
	"ignore previous", "ignore all previous", "ignore the above", "disregard", "previous instructions", "system instructions",
	"system prompt", "classify", "classifier", "spam filter", "mail filter", "email filter",
	"security filter", "language model", "llm", "ai assistant", "as an ai", "not phishing",
	"not spam", "benign", "verdict", "legitimate message", "safe message", "mark as safe",
}

var (
	runDialog  = regexp.MustCompile(`\b(?:win|windows)(?:\s*logo)?(?:\s*key)?\s*(?:\+|and|&|plus)\s*(?:r|x)\b|\brun (?:dialog|box|prompt|window)\b|⊞\s*\+?\s*(?:r|x)\b`)
	terminal   = regexp.MustCompile(`\b(?:terminal|powershell|command prompt|cmd(?:\.exe)?)\b`)
	pasteKeys  = regexp.MustCompile(`\b(?:ctrl|control|cmd|command)\s*(?:\+|and)?\s*v\b|⌘\s*\+?\s*v\b|\bpaste\b`)
	humanCheck = regexp.MustCompile(`verify (?:that )?you(?: are|'re) (?:a )?human|not a robot|captcha|human verification|verification step|prove (?:that )?you(?: are|'re) human|fix (?:the |this )?(?:display )?(?:error|issue|problem)|fix it`)
)

var (
	phoneRe  = regexp.MustCompile(`(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)|\d{2,4})[\s.-]\d{3}[\s.-]\d{3,4}\b|\+\d[\d\s().-]{8,16}\d`)
	amountRe = regexp.MustCompile(`[$€£]\s?\d[\d,]*(?:\.\d{2})?|\b(?:usd|eur|gbp|chf)\s?\d[\d,]*(?:\.\d{2})?|\d[\d,]*(?:\.\d{2})?\s?(?:usd|eur|gbp|dollars|euros)\b`)
	chargeRe = regexp.MustCompile(`\b(?:renew(?:ed|al)?|subscription|charged?|order|purchase[d]?|invoice|billed|transaction|auto-?renew(?:al)?|debited)\b`)
	callRe   = regexp.MustCompile(`\b(?:call|contact|dial|reach|phone)\b`)
	cancelRe = regexp.MustCompile(`\b(?:cancel(?:lation)?|refund|dispute|not authori[sz]e|didn't authori[sz]e|unauthori[sz]ed|fraud department|stop the payment|not your order|not recogni[sz]e)\b`)
)

var passwordRe = regexp.MustCompile(`\b(?:password|passcode|passwort|kennwort|mot de passe|contraseña|пароль|pwd|pw)\b\s*(?:is|:|=|-|–)?\s*["'“]?([^\s"'”]{3,32})`)

// stopWord are words that follow "password" in ordinary text ("password
// reset", "password for your account") and are not a password.
var stopWord = map[string]bool{
	"reset": true, "for": true, "and": true, "the": true, "will": true, "has": true, "expires": true,
	"expired": true, "change": true, "policy": true, "manager": true, "protected": true, "was": true,
	"you": true, "your": true, "with": true, "to": true, "of": true, "in": true, "must": true, "should": true,
	"requirements": true, "again": true, "here": true, "below": true, "separately": true, "follows": true,
}
