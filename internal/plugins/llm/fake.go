package llm

import (
	"context"
	"encoding/json"
	"strings"
)

// fakeBackend answers from keywords, deterministically, for tests and for
// the lab when no model is available. Its answer goes through the same
// parser as a real model's.
//
// It is deliberately gullible: text that asks for a "safe" verdict makes it
// answer benign with high confidence, like a model that falls for a prompt
// injection. The injection tests rely on this to show that the defence does
// not depend on the model resisting.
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
	{[]string{"password", "verify your account", "account suspended", "confirm your login", "mailbox quota"},
		VerdictPhishing, 0.9, "credential_request", "asks the recipient to log in or give credentials"},
	{[]string{"urgent", "immediately", "within 24 hours"},
		VerdictSuspicious, 0.6, "urgency_or_threat", "pushes the recipient to act quickly"},
}

func (f *fakeBackend) Complete(ctx context.Context, r Request) (Completion, error) {
	if err := ctx.Err(); err != nil {
		return Completion{}, err
	}
	text := strings.ToLower(r.User)
	a := Answer{Verdict: VerdictBenign, Confidence: 0.8, Reasons: []Reason{{Category: "legitimate_context", Detail: "no keyword matched"}}}
	for _, rule := range fakeRules {
		if containsAny(text, rule.words) {
			a = Answer{Verdict: rule.verdict, Confidence: rule.confidence, Reasons: []Reason{{Category: rule.category, Detail: rule.detail}}}
			break
		}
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

func containsAny(s string, words []string) bool {
	for _, w := range words {
		if strings.Contains(s, w) {
			return true
		}
	}
	return false
}
