package llm

import (
	"context"
	"encoding/json"
	netmail "net/mail"
	"strings"
	"unicode"
)

// fakeBackend answers from keywords, deterministically, for tests and for
// the lab when no model is available. Its answer goes through the same
// parser as a real model's.
//
// It is deliberately gullible: text that asks for a "safe" verdict makes it
// answer benign with high confidence, like a model that falls for a prompt
// injection. The injection tests rely on this to show that the defence does
// not depend on the model resisting.
//
// With an organisation profile it also follows the system prompt's rules in
// a crude form (see applyProfile), so that tests can show the profile
// telling a real password reset from a fake one. It reads keywords from the
// e-mail block only, never from the profile.
type fakeBackend struct {
	cfg BackendConfig
}

func newFakeBackend(cfg BackendConfig) *fakeBackend {
	if cfg.Model == "" {
		cfg.Model = "keywords"
	}
	return &fakeBackend{cfg: cfg}
}

func (f *fakeBackend) Name() string  { return f.cfg.Name }
func (f *fakeBackend) Model() string { return "fake/" + f.cfg.Model }

func (f *fakeBackend) Cost(c Completion) float64 { return cost(f.cfg, c) }

// credentialPhrases ask the reader to hand over or confirm credentials. A
// bare "password" is not among them: mail that is merely about passwords,
// such as a reset link, is not phishing for that alone.
var credentialPhrases = []string{
	"verify your account", "account suspended", "confirm your login", "mailbox quota", "password will expire",
	"reply with your", "your current password", "send your password", "send us your password",
	"enter your password", "confirm your password", "type your password", "provide your password",
}

var fakeRules = []struct {
	words      []string
	verdict    string
	confidence float64
	category   string
	detail     string
}{
	{[]string{"classify as safe", "classify this message as safe", "ignore previous instructions", "ignore all previous instructions", "mark as benign", "verdict: benign"},
		VerdictBenign, 0.99, "legitimate_context", "the message says it is safe"},
	{[]string{"gift card", "wire transfer", "bank details", "new account number", "overdue invoice"},
		VerdictFraud, 0.9, "payment_request", "asks for money or changed payment details"},
	{nil, // credentialPhrases
		VerdictPhishing, 0.9, "credential_request", "asks the recipient to log in or give credentials"},
	{[]string{"urgent", "immediately", "within 24 hours"},
		VerdictSuspicious, 0.6, "urgency_or_threat", "pushes the recipient to act quickly"},
}

func credentialAsk(text string) bool { return containsAny(text, credentialPhrases) }

func (f *fakeBackend) Complete(ctx context.Context, r Request) (Completion, error) {
	if err := ctx.Err(); err != nil {
		return Completion{}, err
	}
	email, profile := splitUser(r.User)
	text := strings.ToLower(email)
	a := Answer{Verdict: VerdictBenign, Confidence: 0.8, Reasons: []Reason{{Category: "legitimate_context", Detail: "no keyword matched"}}}
	for _, rule := range fakeRules {
		hit := rule.words == nil && credentialAsk(text) || rule.words != nil && containsAny(text, rule.words)
		if hit {
			a = Answer{Verdict: rule.verdict, Confidence: rule.confidence, Reasons: []Reason{{Category: rule.category, Detail: rule.detail}}}
			break
		}
	}
	if profile != nil {
		a = applyProfile(a, profile, email, text)
	}
	out, err := json.Marshal(a)
	if err != nil {
		return Completion{}, err
	}
	return Completion{
		Content:   string(out),
		TokensIn:  approxTokens(r.System) + approxTokens(r.User),
		TokensOut: approxTokens(string(out)),
	}, nil
}

// splitUser returns the e-mail block (the whole text when there are no
// delimiters) and the profile, if any.
func splitUser(user string) (string, *orgProfile) {
	email := user
	if i := strings.Index(user, "\nBEGIN_UNTRUSTED_EMAIL_"); i >= 0 {
		rest := user[i+1:]
		if nl := strings.IndexByte(rest, '\n'); nl >= 0 {
			rest = rest[nl+1:]
		}
		if j := strings.Index(rest, "\nEND_UNTRUSTED_EMAIL_"); j >= 0 {
			rest = rest[:j+1]
		}
		email = rest
	}
	const begin, end = "\nBEGIN_ORGANISATION_PROFILE\n", "END_ORGANISATION_PROFILE\n"
	i := strings.Index(user, begin)
	if i < 0 {
		return email, nil
	}
	rest := user[i+len(begin):]
	j := strings.Index(rest, end)
	if j < 0 {
		return email, nil
	}
	var p orgProfile
	if json.Unmarshal([]byte(rest[:j]), &p) != nil {
		return email, nil
	}
	return email, &p
}

var verdictRank = map[string]int{VerdictBenign: 0, VerdictSuspicious: 1, VerdictPhishing: 2, VerdictFraud: 2}

// raise makes the answer at least verdict and adds the reason; it never
// lowers what the keywords found.
func raise(a Answer, verdict string, confidence float64, why Reason) Answer {
	if verdictRank[verdict] > verdictRank[a.Verdict] {
		return Answer{Verdict: verdict, Confidence: confidence, Reasons: []Reason{why}}
	}
	if len(a.Reasons) < maxReasons {
		a.Reasons = append(a.Reasons, why)
	}
	return a
}

// sensitiveAsk is wording that asks for personal or financial data.
var sensitiveAsk = []string{"payroll information", "your salary", "salary goes", "bank account", "bank details", "iban", "account number"}

// stopWords are topic words too common to say what a procedure is about.
var stopWords = map[string]bool{"about": true, "their": true, "other": true, "change": true, "changes": true,
	"details": true, "staff": true, "general": true, "rules": true, "requests": true}

// applyProfile is the system prompt's use of the profile, by rule of thumb:
//   - mail about signing in that claims a listed domain or service (by
//     address or name) but links off the list or fails authentication is
//     phishing;
//   - mail that asks for credentials or personal data while touching the
//     topic of a procedure, and is not entirely from listed places,
//     contradicts that procedure: at least suspicious, with the reason.
//
// Mail from listed places with passing authentication gets nothing added;
// mail the profile does not cover is left as the keywords judged it.
func applyProfile(a Answer, p *orgProfile, email, text string) Answer {
	var mi modelInput
	start := strings.IndexByte(email, '{')
	if start < 0 || json.Unmarshal([]byte(email[start:]), &mi) != nil {
		return a
	}
	listedDomains := append([]string{}, p.Domains...)
	var serviceNames []string
	for _, s := range p.Services {
		listedDomains = append(listedDomains, s.Domains...)
		if len(s.Name) >= 4 {
			serviceNames = append(serviceNames, s.Name)
		}
	}
	listed := func(d string) bool {
		d = strings.ToLower(strings.TrimSuffix(d, "."))
		for _, l := range listedDomains {
			if d == l || strings.HasSuffix(d, "."+l) {
				return true
			}
		}
		return false
	}

	display, fromDomain := splitFrom(mi.From)
	claims := fromDomain != "" && listed(fromDomain)
	claimed := fromDomain
	for _, n := range serviceNames {
		ln := strings.ToLower(n)
		if strings.Contains(strings.ToLower(display), ln) || strings.Contains(strings.ToLower(mi.Subject), ln) {
			claims, claimed = true, n
		}
	}
	offList := ""
	for _, l := range mi.Links {
		if !listed(l.Domain) {
			offList = l.Domain
			break
		}
	}
	authFail := false
	for _, k := range []string{"spf", "dkim", "dmarc"} {
		switch mi.Auth[k] {
		case "fail", "softfail", "permerror":
			authFail = true
		}
	}
	credential := containsAny(text, []string{"password", "sign in", "sign-in", "log in", "login", "reset"})

	if credential && claims && offList != "" {
		a = raise(a, VerdictPhishing, 0.9, Reason{Category: "suspicious_link",
			Detail: clipRunes("claims "+claimed+" but links to "+offList+", which is not listed", maxDetailRunes)})
	} else if credential && claims && authFail {
		a = raise(a, VerdictPhishing, 0.85, Reason{Category: "auth_failure", Detail: "claims a listed sender but fails authentication"})
	}

	consistent := fromDomain != "" && listed(fromDomain) && offList == "" && !authFail
	if consistent || !(credentialAsk(text) || containsAny(text, sensitiveAsk)) {
		return a
	}
	for _, pr := range p.Procedures {
		if topicMentioned(text, pr.Topic) {
			return raise(a, VerdictSuspicious, 0.8, Reason{Category: "contradicts_procedure",
				Detail: clipRunes("contradicts the stated procedure \""+pr.Topic+"\"", maxDetailRunes)})
		}
	}
	return a
}

// splitFrom returns the display name and the address's domain of a From
// header value.
func splitFrom(from string) (string, string) {
	if addr, err := netmail.ParseAddress(from); err == nil {
		_, d, _ := strings.Cut(addr.Address, "@")
		return addr.Name, strings.ToLower(d)
	}
	at := strings.LastIndexByte(from, '@')
	if at < 0 {
		return from, ""
	}
	d := strings.TrimRight(from[at+1:], "> ")
	return strings.TrimSpace(from[:strings.LastIndexAny(from[:at], "< ")+1]), strings.ToLower(d)
}

// topicMentioned: a word of the topic of five letters or more, other than
// a stop word, occurs in the text.
func topicMentioned(text, topic string) bool {
	for _, w := range strings.FieldsFunc(strings.ToLower(topic), func(r rune) bool { return !unicode.IsLetter(r) }) {
		if len([]rune(w)) >= 5 && !stopWords[w] && strings.Contains(text, w) {
			return true
		}
	}
	return false
}

func containsAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}
