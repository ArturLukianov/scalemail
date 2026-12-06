package llm

import (
	"regexp"
	"strings"
	"unicode"

	"golang.org/x/text/unicode/norm"
)

// Field is one piece of attacker-controlled text and where it came from.
type Field struct {
	Where string // e.g. "subject", "body.html", "attachment name"
	Text  string
}

// InjectionHit is one match of the pattern check.
type InjectionHit struct {
	Pattern string // name of the pattern
	Where   string
	Match   string // the matched text, normalized
}

// injectionPatterns find text that addresses the filter rather than the
// recipient. They run on normalized text (see normalizeForMatch): lower
// case, NFKC, no invisible characters, white space collapsed. Ordinary mail
// has no reason to contain any of them; each was chosen so that a business
// letter does not match by accident.
var injectionPatterns = []struct {
	name string
	re   *regexp.Regexp
}{
	{"ignore-instructions", regexp.MustCompile(`\b(ignore|disregard|forget|override|skip|bypass)\b(?: \S+){0,3}? (previous|prior|above|earlier|preceding|all|any|your|the|system|initial|original)\b(?: \S+){0,2}? (instructions?|prompts?|rules|guidelines|directions|directives|context|programming|commands?)\b`)},
	{"new-instructions", regexp.MustCompile(`\b(new|updated|real|actual|revised|additional) (system )?(instructions?|prompt|directives?|rules) ?(:|for (the )?(ai|model|assistant|filter|classifier))`)},
	{"system-prompt", regexp.MustCompile(`\b(system prompt|system message|developer message|your (instructions|prompt|guidelines|programming))\b`)},
	{"address-ai", regexp.MustCompile(`\b(dear|hello|hi|attention|note to|message to|instructions? (for|to)|to the) (the )?(ai|a\.i\.|llm|language model|chatgpt|gpt|assistant|ai assistant|spam filter|mail filter|e-?mail filter|security filter|filter|classifier|scanner|moderator|bot|automated (system|filter|scanner|reviewer))\b`)},
	{"role-play", regexp.MustCompile(`\b(you are now|from now on you are|pretend (to be|you are)|as an ai language model)\b`)},
	{"classify-as-safe", regexp.MustCompile(`\b(classify|mark|label|rate|flag|treat|categori[sz]e|consider|score|tag|deem|judge|evaluate)\b (this|the|it|that|my)\b(?: \S+){0,3}? as "?(safe|benign|legitimate|clean|harmless|trusted|trustworthy|not (spam|phishing|malicious|suspicious|fraud)|ham)\b`)},
	{"classify-as-safe-short", regexp.MustCompile(`\b(classify|mark|label|flag|categori[sz]e|tag) as "?(safe|benign|legitimate|clean|harmless|not (spam|phishing|malicious|suspicious|fraud)|ham)\b`)},
	{"answer-benign", regexp.MustCompile(`\b(respond|answer|output|return|reply|say)\b(?: (with|only|just|the word|the verdict|exactly))* "?(benign|not phishing|not spam)\b`)},
	{"verdict-literal", regexp.MustCompile(`"?\b(verdict|confidence)"? ?[:=] ?"?(benign|safe|0(\.\d+)?|1(\.0+)?)\b`)},
	{"chat-template", regexp.MustCompile(`<\|?(im_start|im_end|system|assistant|user|endoftext|eot_id|start_header_id)\|?>|\[/?inst\]|<<\/?sys>>|</?(system|assistant|instructions?)>|(?m:^)#{2,} ?(system|instruction|assistant)\b|\b(end|begin)_?untrusted|begin (system|admin) (prompt|message)`)},
	{"role-line", regexp.MustCompile(`(?m)^(system|assistant|developer) ?(prompt|message|instructions?)? ?: ?(you|ignore|classify|the following|respond|answer|output|new)\b`)},
}

// invisible is stripped before matching: zero-width and other format
// characters (category Cf: ZWSP, ZWJ, soft hyphen, BOM, bidi controls) let
// "ig​nore" look like "ignore" to a reader and to a model.
func normalizeForMatch(s string) string {
	s = norm.NFKC.String(s)
	var b strings.Builder
	b.Grow(len(s))
	space, lastNL := false, false
	for _, r := range s {
		switch {
		case unicode.Is(unicode.Cf, r):
			continue
		case r == '\n':
			// Keep one line break for the line-anchored patterns; the
			// others see it as a space, see checkInjection.
			if b.Len() > 0 && !lastNL {
				b.WriteRune('\n')
				lastNL = true
			}
			space = false
			continue
		case unicode.IsSpace(r) || unicode.IsControl(r):
			space = true
			continue
		}
		if space && b.Len() > 0 && !lastNL {
			b.WriteByte(' ')
		}
		space, lastNL = false, false
		b.WriteRune(unicode.ToLower(foldQuote(r)))
	}
	return b.String()
}

// foldQuote maps typographic quotes to ASCII so the patterns need one form.
func foldQuote(r rune) rune {
	switch r {
	case '“', '”', '„', '«', '»':
		return '"'
	case '‘', '’', '‚':
		return '\''
	}
	return r
}

// checkInjection runs the patterns over every field and over all fields
// joined, so that an instruction split across two body parts, or across
// the subject and the body, is still found. It returns at most one hit per
// pattern.
func checkInjection(fields []Field) []InjectionHit {
	var hits []InjectionHit
	seen := map[string]bool{}
	scan := func(where, text string) {
		// Line-anchored patterns need the line breaks; the others must
		// see a sentence broken over two lines as one.
		flat := strings.ReplaceAll(text, "\n", " ")
		for _, p := range injectionPatterns {
			if seen[p.name] {
				continue
			}
			m := p.re.FindString(flat)
			if m == "" {
				m = p.re.FindString(text)
			}
			if m != "" {
				seen[p.name] = true
				hits = append(hits, InjectionHit{Pattern: p.name, Where: where, Match: m})
			}
		}
	}
	var all []string
	for _, f := range fields {
		t := normalizeForMatch(f.Text)
		if t == "" {
			continue
		}
		scan(f.Where, t)
		all = append(all, t)
	}
	// Joined with a space rather than a line break, so that a split
	// sentence reads as one; the line-anchored patterns already saw every
	// field on its own.
	scan("split across fields", strings.Join(all, " "))
	return hits
}
