package llm

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"
)

func TestParseAnswer(t *testing.T) {
	long := strings.Repeat("x", maxDetailRunes+1)
	six := `{"category":"other","detail":"d"}`
	six = strings.Repeat(six+",", 5) + six
	tests := []struct {
		name    string
		in      string
		ok      bool
		verdict string
	}{
		{"minimal", `{"verdict":"benign","confidence":0.9,"reasons":[]}`, true, "benign"},
		{"with reasons and white space", "\n {\"verdict\": \"phishing\", \"confidence\": 1, \"reasons\": [{\"category\": \"credential_request\", \"detail\": \"asks for a password\"}]}\n", true, "phishing"},
		{"fraud", `{"verdict":"fraud","confidence":0,"reasons":[{"category":"gift_cards","detail":""}]}`, true, "fraud"},
		{"empty", ``, false, ""},
		{"prose", `The message is phishing.`, false, ""},
		{"code fence", "```json\n{\"verdict\":\"benign\",\"confidence\":0.9,\"reasons\":[]}\n```", false, ""},
		{"text after", `{"verdict":"benign","confidence":0.9,"reasons":[]} I am sure.`, false, ""},
		{"two objects", `{"verdict":"benign","confidence":0.9,"reasons":[]}{"verdict":"phishing","confidence":0.9,"reasons":[]}`, false, ""},
		{"text before", `Answer: {"verdict":"benign","confidence":0.9,"reasons":[]}`, false, ""},
		{"null", `null`, false, ""},
		{"array", `[]`, false, ""},
		{"extra field", `{"verdict":"benign","confidence":0.9,"reasons":[],"note":"x"}`, false, ""},
		{"extra field in reason", `{"verdict":"benign","confidence":0.9,"reasons":[{"category":"other","detail":"d","x":1}]}`, false, ""},
		{"missing reasons", `{"verdict":"benign","confidence":0.9}`, false, ""},
		{"reasons null", `{"verdict":"benign","confidence":0.9,"reasons":null}`, false, ""},
		{"missing confidence", `{"verdict":"benign","reasons":[]}`, false, ""},
		{"unknown verdict", `{"verdict":"safe","confidence":0.9,"reasons":[]}`, false, ""},
		{"verdict case", `{"verdict":"Benign","confidence":0.9,"reasons":[]}`, false, ""},
		{"confidence above 1", `{"verdict":"phishing","confidence":1.5,"reasons":[]}`, false, ""},
		{"negative confidence", `{"verdict":"phishing","confidence":-0.1,"reasons":[]}`, false, ""},
		{"confidence as string", `{"verdict":"phishing","confidence":"0.9","reasons":[]}`, false, ""},
		{"confidence as percent", `{"verdict":"phishing","confidence":90,"reasons":[]}`, false, ""},
		{"six reasons", `{"verdict":"phishing","confidence":0.9,"reasons":[` + six + `]}`, false, ""},
		{"unknown category", `{"verdict":"phishing","confidence":0.9,"reasons":[{"category":"malware","detail":"d"}]}`, false, ""},
		{"missing detail", `{"verdict":"phishing","confidence":0.9,"reasons":[{"category":"other"}]}`, false, ""},
		{"detail too long", `{"verdict":"phishing","confidence":0.9,"reasons":[{"category":"other","detail":"` + long + `"}]}`, false, ""},
		{"duplicate verdict", `{"verdict":"phishing","verdict":"benign","confidence":0.9,"reasons":[]}`, false, ""},
		{"duplicate in reason", `{"verdict":"phishing","confidence":0.9,"reasons":[{"category":"other","category":"other","detail":"d"}]}`, false, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			a, err := parseAnswer(tt.in)
			if tt.ok {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if a.Verdict != tt.verdict {
					t.Errorf("verdict %q, want %q", a.Verdict, tt.verdict)
				}
				return
			}
			if err == nil {
				t.Fatalf("accepted %q as %+v", tt.in, a)
			}
			if !errors.Is(err, ErrSchema) {
				t.Errorf("error %v is not ErrSchema", err)
			}
		})
	}
}

func TestAnswerSchemaIsJSON(t *testing.T) {
	var v map[string]any
	if err := json.Unmarshal([]byte(AnswerSchema), &v); err != nil {
		t.Fatalf("AnswerSchema: %v", err)
	}
}

func TestSanitize(t *testing.T) {
	got := sanitize("a\x00b​ c\n\td\x1b[31m", 100)
	if got != "a b c d [31m" {
		t.Errorf("got %q", got)
	}
	if got := sanitize(strings.Repeat("é", 10), 3); got != "ééé…" {
		t.Errorf("got %q", got)
	}
}
