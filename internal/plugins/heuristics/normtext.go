package heuristics

import (
	"strings"
	"unicode"
)

// latinLookalike maps Cyrillic and Greek letters that look like Latin ones
// to those Latin letters. Used only inside words that also have Latin
// letters: "pаsswоrd" with a Cyrillic а and о is "password" to a reader and
// must be to the phrase rules too, while a Russian or Greek word stays as it
// is.
var latinLookalike = map[rune]rune{
	// Cyrillic lower case
	'а': 'a', 'в': 'b', 'е': 'e', 'ё': 'e', 'к': 'k', 'м': 'm', 'н': 'h', 'о': 'o', 'р': 'p', 'с': 'c',
	'т': 't', 'у': 'y', 'х': 'x', 'і': 'i', 'ї': 'i', 'ј': 'j', 'ѕ': 's', 'ԁ': 'd', 'һ': 'h', 'ԛ': 'q',
	'ԝ': 'w', 'ӏ': 'l', 'ɡ': 'g', 'ү': 'y',
	// Cyrillic upper case
	'А': 'A', 'В': 'B', 'Е': 'E', 'К': 'K', 'М': 'M', 'Н': 'H', 'О': 'O', 'Р': 'P', 'С': 'C', 'Т': 'T',
	'У': 'Y', 'Х': 'X', 'І': 'I', 'Ј': 'J', 'Ѕ': 'S', 'Ԁ': 'D', 'Һ': 'H', 'Ԛ': 'Q', 'Ԝ': 'W', 'Ӏ': 'I',
	// Greek
	'α': 'a', 'ο': 'o', 'ρ': 'p', 'ι': 'i', 'κ': 'k', 'ν': 'v', 'υ': 'u', 'χ': 'x', 'τ': 't',
	'Α': 'A', 'Β': 'B', 'Ε': 'E', 'Ζ': 'Z', 'Η': 'H', 'Ι': 'I', 'Κ': 'K', 'Μ': 'M', 'Ν': 'N', 'Ο': 'O',
	'Ρ': 'P', 'Τ': 'T', 'Υ': 'Y', 'Χ': 'X',
}

// deconfuse replaces look-alike letters by Latin ones in every word that
// has at least one Latin letter. Format characters do not end a word, so
// that a zero-width space cannot shield half of it.
func deconfuse(s string) string {
	if strings.IndexFunc(s, func(r rune) bool { return latinLookalike[r] != 0 }) < 0 {
		return s
	}
	rs := []rune(s)
	inWord := func(r rune) bool { return unicode.IsLetter(r) || unicode.Is(unicode.Cf, r) }
	for i := 0; i < len(rs); {
		if !inWord(rs[i]) {
			i++
			continue
		}
		j := i
		latin, look := false, false
		for j < len(rs) && inWord(rs[j]) {
			switch {
			case isLatinLetter(rs[j]):
				latin = true
			case latinLookalike[rs[j]] != 0:
				look = true
			}
			j++
		}
		if latin && look {
			for k := i; k < j; k++ {
				if l := latinLookalike[rs[k]]; l != 0 {
					rs[k] = l
				}
			}
		}
		i = j
	}
	return string(rs)
}

func isLatinLetter(r rune) bool { return r < 0x250 && unicode.IsLetter(r) }
