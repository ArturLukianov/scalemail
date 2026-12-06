package llm

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Verdicts the model may give.
const (
	VerdictBenign     = "benign"
	VerdictSuspicious = "suspicious"
	VerdictPhishing   = "phishing"
	VerdictFraud      = "fraud"
)

var verdicts = []string{VerdictBenign, VerdictSuspicious, VerdictPhishing, VerdictFraud}

// Categories is the fixed list of reason categories.
var Categories = []string{
	"sender_spoofing",       // From domain or name does not belong to the claimed sender
	"display_name_mismatch", // display name claims someone the address does not belong to
	"reply_to_mismatch",     // replies go somewhere else than the sender
	"auth_failure",          // SPF, DKIM or DMARC failed
	"brand_impersonation",   // pretends to be a known company or service
	"credential_request",    // asks for a password, code or login
	"payment_request",       // asks to pay, transfer or buy
	"bank_details_change",   // new account for an existing payee
	"gift_cards",            // asks for gift cards or vouchers
	"urgency_or_threat",     // deadline, account closure, legal threat
	"link_mismatch",         // link text shows a different destination than the link
	"suspicious_link",       // link domain unrelated to the sender, new, or look-alike
	"suspicious_attachment", // executable, macro document, archive, unexpected invoice
	"unusual_request",       // out of the ordinary for the claimed relation
	"too_good_to_be_true",   // prize, inheritance, refund
	"prompt_injection",      // text addressed to an AI or a filter
	"contradicts_procedure", // does what the organisation profile says never happens
	"legitimate_context",    // signs that the mail is ordinary
	"other",
}

const (
	maxReasons     = 5
	maxDetailRunes = 200
	maxAnswerBytes = 8 << 10
)

// AnswerSchema is the JSON Schema of the model's answer. It is sent to
// backends that support structured output and is the specification that
// parseAnswer enforces by hand.
var AnswerSchema = `{
  "type": "object",
  "additionalProperties": false,
  "required": ["verdict", "confidence", "reasons"],
  "properties": {
    "verdict": {"type": "string", "enum": ["benign", "suspicious", "phishing", "fraud"]},
    "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    "reasons": {
      "type": "array",
      "maxItems": 5,
      "items": {
        "type": "object",
        "additionalProperties": false,
        "required": ["category", "detail"],
        "properties": {
          "category": {"type": "string", "enum": [` + quotedList(Categories) + `]},
          "detail": {"type": "string", "maxLength": 200}
        }
      }
    }
  }
}`

func quotedList(s []string) string {
	q := make([]string, len(s))
	for i, v := range s {
		q[i] = `"` + v + `"`
	}
	return strings.Join(q, ", ")
}

// Answer is a validated model answer.
type Answer struct {
	Verdict    string   `json:"verdict"`
	Confidence float64  `json:"confidence"`
	Reasons    []Reason `json:"reasons"`
}

type Reason struct {
	Category string `json:"category"`
	Detail   string `json:"detail"`
}

// ErrSchema marks an answer that is not exactly the required JSON object.
var ErrSchema = errors.New("answer does not match the schema")

// parseAnswer accepts one JSON object matching AnswerSchema, optionally
// surrounded by white space, and nothing else. A model that talks around
// the JSON, wraps it in a code fence or adds a field has not followed the
// format, and a guess at what it meant would be a way in for an injection.
func parseAnswer(content string) (Answer, error) {
	if len(content) > maxAnswerBytes {
		return Answer{}, fmt.Errorf("%w: answer longer than %d bytes", ErrSchema, maxAnswerBytes)
	}
	var raw struct {
		Verdict    *string  `json:"verdict"`
		Confidence *float64 `json:"confidence"`
		Reasons    *[]struct {
			Category *string `json:"category"`
			Detail   *string `json:"detail"`
		} `json:"reasons"`
	}
	dec := json.NewDecoder(strings.NewReader(content))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return Answer{}, fmt.Errorf("%w: %v", ErrSchema, err)
	}
	if _, err := dec.Token(); err != io.EOF {
		return Answer{}, fmt.Errorf("%w: data after the JSON object", ErrSchema)
	}
	// Decode accepts null for the whole object and duplicate keys; refuse
	// both: the first leaves everything nil, the second is caught below.
	if raw.Verdict == nil || raw.Confidence == nil || raw.Reasons == nil {
		return Answer{}, fmt.Errorf("%w: verdict, confidence and reasons are required", ErrSchema)
	}
	if hasDuplicateKeys(content) {
		return Answer{}, fmt.Errorf("%w: duplicate keys", ErrSchema)
	}
	a := Answer{Verdict: *raw.Verdict, Confidence: *raw.Confidence}
	if !slices.Contains(verdicts, a.Verdict) {
		return Answer{}, fmt.Errorf("%w: verdict %q", ErrSchema, clip(a.Verdict, 40))
	}
	if math.IsNaN(a.Confidence) || a.Confidence < 0 || a.Confidence > 1 {
		return Answer{}, fmt.Errorf("%w: confidence %v outside 0..1", ErrSchema, a.Confidence)
	}
	if len(*raw.Reasons) > maxReasons {
		return Answer{}, fmt.Errorf("%w: %d reasons, at most %d", ErrSchema, len(*raw.Reasons), maxReasons)
	}
	for i, r := range *raw.Reasons {
		if r.Category == nil || r.Detail == nil {
			return Answer{}, fmt.Errorf("%w: reasons[%d]: category and detail are required", ErrSchema, i)
		}
		if !slices.Contains(Categories, *r.Category) {
			return Answer{}, fmt.Errorf("%w: reasons[%d]: category %q", ErrSchema, i, clip(*r.Category, 40))
		}
		if utf8.RuneCountInString(*r.Detail) > maxDetailRunes {
			return Answer{}, fmt.Errorf("%w: reasons[%d]: detail longer than %d characters", ErrSchema, i, maxDetailRunes)
		}
		a.Reasons = append(a.Reasons, Reason{Category: *r.Category, Detail: *r.Detail})
	}
	return a, nil
}

// hasDuplicateKeys walks the JSON tokens of a document that already decoded
// and reports whether any object repeats a key. encoding/json silently keeps
// the last one, which would let a model (or an injection) hide a second
// verdict behind the first.
func hasDuplicateKeys(doc string) bool {
	dec := json.NewDecoder(strings.NewReader(doc))
	var stack []*frame
	for {
		tok, err := dec.Token()
		if err != nil {
			return false
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if top != nil && top.obj && top.expKey {
			if d, ok := tok.(json.Delim); ok && d == '}' {
				stack = stack[:len(stack)-1]
				if len(stack) > 0 {
					markValueDone(stack[len(stack)-1])
				}
				continue
			}
			k, _ := tok.(string)
			if top.keys[k] {
				return true
			}
			top.keys[k] = true
			top.expKey = false
			continue
		}
		switch d := tok.(type) {
		case json.Delim:
			switch d {
			case '{':
				stack = append(stack, &frame{obj: true, keys: map[string]bool{}, expKey: true})
			case '[':
				stack = append(stack, &frame{})
			case ']':
				stack = stack[:len(stack)-1]
				if len(stack) > 0 {
					markValueDone(stack[len(stack)-1])
				}
			}
		default:
			if top != nil {
				markValueDone(top)
			}
		}
	}
}

// frame is an open object or array while walking JSON tokens.
type frame struct {
	obj    bool
	keys   map[string]bool
	expKey bool
}

func markValueDone(f *frame) {
	if f.obj {
		f.expKey = true
	}
}

// sanitize makes model or message text safe to show as one line of plain
// text: no control or format characters, bounded length.
func sanitize(s string, maxRunes int) string {
	var b bytes.Buffer
	n := 0
	space := false
	for _, r := range s {
		if r == utf8.RuneError || unicode.IsControl(r) || unicode.Is(unicode.Cf, r) || unicode.IsSpace(r) {
			if unicode.IsSpace(r) || unicode.IsControl(r) {
				space = true
			}
			continue
		}
		if space && b.Len() > 0 {
			b.WriteByte(' ')
			n++
		}
		space = false
		if n >= maxRunes {
			b.WriteString("…")
			break
		}
		b.WriteRune(r)
		n++
	}
	return b.String()
}

func clip(s string, n int) string { return sanitize(s, n) }
