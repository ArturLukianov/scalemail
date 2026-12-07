package heuristics

import (
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// A pack is the wording of one language for the rules that read text:
// pressure phrases (HEUR-URGENCY, HEUR-CALENDAR-LURE), the account topics
// (topic.account), paste-and-run steps (HEUR-PASTE-AND-RUN), the charge
// notice of callback phishing (HEUR-CALLBACK-PHONE), an archive password in
// the text (HEUR-ARCHIVE-PASSWORD) and the words of hidden text that
// address a machine (HEUR-HIDDEN-TEXT). Adding a language is adding a pack
// file and a line in packs; the rules run every pack over every message, so
// a mail that mixes languages, or whose language the detector cannot tell,
// is still read by all of them.
//
// English is the reference pack and its patterns are unchanged from before
// packs existed. The other packs match on their own folded text (see fold
// below), never on foldText's: foldText turns Cyrillic look-alike letters
// inside Latin words into Latin, which is right for "pаssword" and wrong
// for Russian.
type pack struct {
	lang string
	// fold prepares text for this pack; foldID names it, so that packs
	// with the same fold share the work.
	fold   func(string) string
	foldID string
	// substring: literal phrases match anywhere, not at word boundaries
	// (Chinese has no spaces between words).
	substring bool
	// lead is how many letters of a body count as its opening for the
	// account topic (see topicLead).
	lead int

	urgency   []string // literal phrases; the English list is replaced by the urgency_phrases setting
	urgencyRe []pat    // patterns for inflected languages; the matched text is the evidence
	topics    []topicPat

	runDialog, pasteKeys, terminal, humanCheck *pat

	amount, charge, call, cancel *pat // callback phishing; nil amount falls back to English amounts

	archivePassword *regexp.Regexp // group 1 is the password
	passwordOK      func(string) bool

	machineWords []string
}

// pat is a pattern with an optional negation guard: with neg, a match
// that contains the word "не" ("ни", "не" also in Ukrainian) is skipped,
// so that "реквизиты не изменились" is not a change of bank details. RE2
// has no look-behind to say this inside the pattern.
type pat struct {
	re    *regexp.Regexp
	neg   bool
	bound bool // made by words(): the match starts with the boundary character
}

type topicPat struct {
	kind string
	pat
}

var negWord = regexp.MustCompile(`(?:^|[^\p{L}])(?:не|ни)(?:[^\p{L}]|$)`)

// find returns the index of the first acceptable match, or nil.
func (p *pat) find(s string) []int {
	if p == nil || p.re == nil {
		return nil
	}
	if !p.neg {
		return p.re.FindStringIndex(s)
	}
	for _, loc := range p.re.FindAllStringIndex(s, 20) {
		if !negWord.MatchString(s[loc[0]:loc[1]]) {
			return loc
		}
	}
	return nil
}

// findString returns the first acceptable match, without the boundary
// character a words() pattern starts with.
func (p *pat) findString(s string) string {
	loc := p.find(s)
	if loc == nil {
		return ""
	}
	m := s[loc[0]:loc[1]]
	if p.bound {
		if r, n := utf8.DecodeRuneInString(m); !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			m = m[n:]
		}
	}
	return m
}

// re wraps an English pattern (no negation guard).
func re(r *regexp.Regexp) *pat { return &pat{re: r} }

// words compiles alternatives that must start at a word boundary. Go's \b
// knows only ASCII letters, so for Cyrillic the boundary is written out.
func words(alts ...string) *regexp.Regexp {
	return regexp.MustCompile(`(?:^|[^\p{L}\p{N}])(?:` + strings.Join(alts, "|") + `)`)
}

// wpat is words() as a pat with the negation guard.
func wpat(alts ...string) pat { return pat{re: words(alts...), neg: true, bound: true} }

// wpatPlain is words() as a pat without the guard, for patterns that
// contain "не" themselves ("не прошёл").
func wpatPlain(alts ...string) pat { return pat{re: words(alts...), bound: true} }

func ptr(p pat) *pat { return &p }

// packs in matching order. English first, so that its evidence comes first
// and reads as before.
var packs = []*pack{packEN, packRU, packUK, packZH}

// packFor returns the pack of a language, or nil.
func packFor(lang string) *pack {
	for _, p := range packs {
		if p.lang == lang {
			return p
		}
	}
	return nil
}

// matchLiteral finds a literal phrase as the pack matches literals.
func (pk *pack) matchLiteral(text, ph string) bool {
	if pk.substring {
		return strings.Contains(text, ph)
	}
	return containsPhrase(text, ph)
}

// cyrLookalike maps Latin letters that look like Cyrillic ones to those
// Cyrillic letters, for words that are mostly Cyrillic: "пaроль" with a
// Latin a is "пароль" to a reader.
var cyrLookalike = map[rune]rune{
	'a': 'а', 'c': 'с', 'e': 'е', 'o': 'о', 'p': 'р', 'x': 'х', 'y': 'у', 'k': 'к', 'i': 'і',
	'A': 'А', 'B': 'В', 'C': 'С', 'E': 'Е', 'H': 'Н', 'K': 'К', 'M': 'М', 'O': 'О', 'P': 'Р',
	'T': 'Т', 'X': 'Х', 'Y': 'У', 'I': 'І',
}

// foldCyrillic prepares text for the Cyrillic packs: Latin look-alike
// letters inside mostly Cyrillic words become Cyrillic, then lower case,
// ё becomes е (Russian writes both), format characters go, typographic
// apostrophes become plain (Ukrainian uses them inside words), white space
// collapses.
func foldCyrillic(s string) string {
	rs := []rune(s)
	inWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.Is(unicode.Cf, r) }
	for i := 0; i < len(rs); {
		if !inWord(rs[i]) {
			i++
			continue
		}
		j := i
		cyr, lat := 0, 0
		for j < len(rs) && inWord(rs[j]) {
			switch {
			case unicode.Is(unicode.Cyrillic, rs[j]):
				cyr++
			case isLatinLetter(rs[j]):
				lat++
			}
			j++
		}
		if cyr > lat && lat > 0 {
			for k := i; k < j; k++ {
				if c, ok := cyrLookalike[rs[k]]; ok {
					rs[k] = c
				}
			}
		}
		i = j
	}
	var b strings.Builder
	b.Grow(len(s))
	space := true
	for _, r := range strings.ToLower(string(rs)) {
		switch {
		case unicode.Is(unicode.Cf, r):
			continue
		case unicode.IsSpace(r):
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		case r == 'ё':
			r = 'е'
		case r == '’' || r == 'ʼ' || r == '`':
			r = '\''
		}
		b.WriteRune(r)
		space = false
	}
	return strings.TrimSpace(b.String())
}

// foldCJK prepares text for the Chinese pack: no white space at all (a line
// break may fall inside a phrase), no format characters, full-width Latin
// letters, digits and signs made half-width, lower case.
func foldCJK(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		switch {
		case unicode.IsSpace(r) || unicode.Is(unicode.Cf, r):
			continue
		case r >= 0xFF01 && r <= 0xFF5E && !strings.ContainsRune("，：；！？（）", r):
			r -= 0xFEE0
		}
		b.WriteRune(unicode.ToLower(r))
	}
	return b.String()
}
