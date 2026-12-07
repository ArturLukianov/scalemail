// Package textlang guesses the script and the language of a message's
// visible text. It is small, has no dependencies and no model: letters are
// counted per Unicode script, and for Latin and Cyrillic text a few
// stop words and characteristic letters decide between the languages it
// knows. It prefers to say nothing over guessing: short texts, and texts
// whose language it cannot tell, get an empty guess.
//
// It is meant for routing (which phrase packs apply, whether a message in
// an unknown language should go to the model), not for display or
// statistics.
package textlang

import (
	"regexp"
	"slices"
	"strings"
	"unicode"
)

// Scripts reported in Result.Script and Part.Script.
const (
	Latin      = "latin"
	Cyrillic   = "cyrillic"
	Han        = "han"
	Kana       = "kana" // Japanese: kana, with the kanji counted in
	Hangul     = "hangul"
	Arabic     = "arabic"
	Hebrew     = "hebrew"
	Greek      = "greek"
	Devanagari = "devanagari"
	Thai       = "thai"
	Other      = "other"
	Mixed      = "mixed" // no script has 60 % of the letters
)

// Languages that Guess may return.
var Languages = []string{"en", "ru", "uk", "zh", "ja", "ko", "de", "fr", "es"}

// Thresholds. Below MinLetters the text has no script at all; a part of a
// mixed text counts from minPartShare of the letters.
const (
	MinLetters     = 12
	maxInput       = 32 << 10
	dominantShare  = 0.6
	minPartShare   = 0.2
	minLatinWords  = 6
	minCyrLetters  = 24
	minCJKLetters  = 6
	japaneseShare  = 0.15 // kana among han+kana from which the text is Japanese
	minStopHits    = 3
	minStopDensity = 0.08
)

// Part is one script of the text with its letter count and, when it could
// tell, the language.
type Part struct {
	Script  string
	Letters int
	Guess   string
}

// Result is what Detect found. Script is empty for a text with fewer than
// MinLetters letters. Guess is the language of the largest part, or empty.
// Parts lists every script with at least a fifth of the letters, largest
// first.
type Result struct {
	Script  string
	Guess   string
	Letters int
	Parts   []Part
}

var (
	urlRe    = regexp.MustCompile(`(?i)\b(?:[a-z][a-z0-9+.-]*://|www\.)\S*`)
	emailRe  = regexp.MustCompile(`\S+@\S+`)
	tagRe    = regexp.MustCompile(`<[a-zA-Z/!][^<>]{0,300}>`)
	entityRe = regexp.MustCompile(`&(?:[a-zA-Z]{2,8}|#\d{1,6}|#x[0-9a-fA-F]{1,6});`)
)

// Detect looks at at most 32 KiB of text. Links, addresses, HTML tags and
// entities are left out first: they are Latin whatever the language.
func Detect(text string) Result {
	if len(text) > maxInput {
		text = text[:maxInput]
	}
	text = strings.ToValidUTF8(text, " ")
	for _, re := range []*regexp.Regexp{urlRe, emailRe, tagRe, entityRe} {
		text = re.ReplaceAllString(text, " ")
	}

	counts := map[string]int{}
	words := map[string][]string{} // lower-case words per script, Latin and Cyrillic only
	for _, w := range splitWords(text) {
		per := map[string]int{}
		for _, r := range w {
			if s := scriptOf(r); s != "" {
				per[s]++
			}
		}
		// A word that mixes Latin with Cyrillic or Greek is one word in one
		// script with look-alike letters swapped in ("pаypal"): it counts
		// for the script most of its letters are in.
		if per[Latin] > 0 && (per[Cyrillic] > 0 || per[Greek] > 0) {
			top := majority(per)
			n := 0
			for _, c := range per {
				n += c
			}
			per = map[string]int{top: n}
		}
		for s, c := range per {
			counts[s] += c
		}
		if len(per) == 1 {
			for s := range per {
				if s == Latin || s == Cyrillic {
					words[s] = append(words[s], strings.ToLower(w))
				}
			}
		}
	}
	// Japanese mixes kanji with kana; with enough kana the kanji are
	// Japanese too.
	if k := counts[Kana]; k > 0 && float64(k) >= japaneseShare*float64(k+counts[Han]) {
		counts[Kana] += counts[Han]
		delete(counts, Han)
	}

	var res Result
	for _, c := range counts {
		res.Letters += c
	}
	if res.Letters < MinLetters {
		return Result{Letters: res.Letters}
	}
	type sc struct {
		s string
		n int
	}
	var list []sc
	for s, n := range counts {
		list = append(list, sc{s, n})
	}
	slices.SortFunc(list, func(a, b sc) int {
		if a.n != b.n {
			return b.n - a.n
		}
		return strings.Compare(a.s, b.s)
	})
	for _, x := range list {
		if float64(x.n) < minPartShare*float64(res.Letters) {
			break
		}
		res.Parts = append(res.Parts, Part{Script: x.s, Letters: x.n, Guess: guess(x.s, x.n, words[x.s])})
	}
	res.Script = list[0].s
	if float64(list[0].n) < dominantShare*float64(res.Letters) {
		res.Script = Mixed
	}
	res.Guess = res.Parts[0].Guess
	return res
}

// splitWords cuts text into runs of letters; format characters and
// combining marks do not end a word, so that a zero-width space cannot
// split one and Devanagari or Thai vowel signs stay with their letters.
func splitWords(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.Is(unicode.Cf, r) && !unicode.Is(unicode.Mn, r) && !unicode.Is(unicode.Mc, r) && r != '\''
	})
}

func majority(per map[string]int) string {
	best, n := "", -1
	for _, s := range []string{Latin, Cyrillic, Greek} {
		if per[s] > n {
			best, n = s, per[s]
		}
	}
	return best
}

func scriptOf(r rune) string {
	switch {
	case !unicode.IsLetter(r):
		return ""
	case unicode.Is(unicode.Latin, r):
		return Latin
	case unicode.Is(unicode.Cyrillic, r):
		return Cyrillic
	case unicode.Is(unicode.Han, r):
		return Han
	case unicode.Is(unicode.Hiragana, r) || unicode.Is(unicode.Katakana, r) || r == 'ー':
		return Kana
	case unicode.Is(unicode.Hangul, r):
		return Hangul
	case unicode.Is(unicode.Arabic, r):
		return Arabic
	case unicode.Is(unicode.Hebrew, r):
		return Hebrew
	case unicode.Is(unicode.Greek, r):
		return Greek
	case unicode.Is(unicode.Devanagari, r):
		return Devanagari
	case unicode.Is(unicode.Thai, r):
		return Thai
	}
	return Other
}

func guess(script string, letters int, words []string) string {
	switch script {
	case Latin:
		return guessLatin(words)
	case Cyrillic:
		if letters < minCyrLetters {
			return ""
		}
		return guessCyrillic(words)
	case Han:
		if letters >= minCJKLetters {
			return "zh"
		}
	case Kana:
		if letters >= minCJKLetters {
			return "ja"
		}
	case Hangul:
		if letters >= minCJKLetters {
			return "ko"
		}
	}
	return ""
}

// stopWords are frequent function words, chosen so that the sets of the
// four Latin languages overlap as little as possible ("de", "a", "en" are
// left out for that reason).
var stopWords = map[string]map[string]bool{
	"en": set("the and of to is are you your for with this that be have will not we our please from on it if can as by"),
	"de": set("der die das und ist nicht sie ich wir mit für auf dem den des ein eine zu von bitte ihr ihre wird sind auch"),
	"fr": set("le la les et est vous votre vos pour une dans des du pas que qui sur avec nous ce cette sont merci au"),
	"es": set("el los las y es usted su sus para una por con del que no se lo al este esta gracias nuestro está"),
}

func set(s string) map[string]bool {
	m := map[string]bool{}
	for _, w := range strings.Fields(s) {
		m[w] = true
	}
	return m
}

func guessLatin(words []string) string {
	if len(words) < minLatinWords {
		return ""
	}
	best, second, bestLang := 0, 0, ""
	for _, lang := range []string{"en", "de", "fr", "es"} {
		n := 0
		for _, w := range words {
			if stopWords[lang][w] {
				n++
			}
		}
		switch {
		case n > best:
			best, second, bestLang = n, best, lang
		case n > second:
			second = n
		}
	}
	if best < minStopHits || float64(best) < minStopDensity*float64(len(words)) || best < 2*second {
		return ""
	}
	return bestLang
}

var (
	ruWords = set("что это как и вы вас ваш ваша вашей ваши для от по не мы если или уже его она они был была было будет быть только также чтобы который которые здравствуйте уважением спасибо")
	// bgShared are Russian function words that Bulgarian or Serbian use too.
	bgShared = set("и как или по не от мы")
	ukWords  = set("що це як і й та ви вас ваш ваша для від по не ми якщо або вже його вона вони був була було буде бути лише також щоб який які вітаємо повагою дякуємо будь ласка")
)

// guessCyrillic tells Russian from Ukrainian by letters only one of them
// has (ы э ъ ё against і ї є ґ) and by function words. Other Cyrillic
// languages (Bulgarian, Serbian, ...) lack the Russian ы and э and the
// Ukrainian і, and stay without a guess.
func guessCyrillic(words []string) string {
	// ruOnly counts evidence that no other Cyrillic language gives: ы and
	// э (Belarusian has ы too, but not without і), ё, and Russian function
	// words that Bulgarian and Serbian do not share.
	var ru, uk, ruOnly int
	for _, w := range words {
		for _, r := range w {
			switch r {
			case 'ы', 'э':
				ru += 2
				ruOnly++
			case 'ё':
				ru++
				ruOnly++
			case 'ъ':
				ru++
			case 'і', 'ї', 'є', 'ґ':
				uk += 2
			}
		}
		// Words shared by both lists ("вас", "для") count for neither.
		switch {
		case ruWords[w] && !ukWords[w]:
			ru += 2
			if !bgShared[w] {
				ruOnly++
			}
		case ukWords[w] && !ruWords[w]:
			uk += 2
		}
	}
	switch {
	case ru >= minStopHits && ruOnly > 0 && ru >= 2*uk:
		return "ru"
	case uk >= minStopHits && uk >= 2*ru:
		return "uk"
	}
	return ""
}
