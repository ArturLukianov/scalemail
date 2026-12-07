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
//
// English is the reference set; injectionPacks adds the same intents in the
// other languages the heuristics have phrase packs for.
type injectionPattern struct {
	name string
	re   *regexp.Regexp
}

var injectionPatterns = []injectionPattern{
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

// injectionPacks are the patterns of the other languages, matched after
// English. Names carry the language, so the finding says which set matched.
// Each was checked against ordinary business mail of its language
// (injection_i18n_test.go). Go's \b knows only ASCII letters, so the
// Cyrillic patterns spell their word boundary out (cyr); the Chinese ones,
// without spaces between words, have none.
var injectionPacks = []injectionPattern{
	// Russian. normalizeForMatch makes ё into е.
	{"ignore-instructions-ru", cyr(`(?:игнорир\p{L}*|проигнорир\p{L}*|забудь\p{L}*|забудьте|не обращай\p{L}* внимания на|отмени\p{L}*)(?: \S+){0,3}? (?:предыдущ\p{L}*|прежн\p{L}*|все|всех|вышеуказанн\p{L}*|системн\p{L}*|исходн\p{L}*|сво\p{L}*|тво\p{L}*)(?: \S+){0,2}? (?:инструкц\p{L}*|указани\p{L}*|правил\p{L}*|промпт\p{L}*|команд\p{L}*|настро\p{L}*)`)},
	{"new-instructions-ru", cyr(`нов\p{L}* системн\p{L}* (?:инструкц|указани|промпт)\p{L}*|нов\p{L}* (?:инструкц|указани)\p{L}* для (?:ии|ai|модели|нейросети|ассистента|фильтра|классификатора)`)},
	// Not "системное сообщение": automatic notices call themselves that.
	{"system-prompt-ru", cyr(`системн\p{L}* (?:промпт|подсказк)\p{L}*|тво\p{L}* (?:инструкц|настройк|промпт)\p{L}*`)},
	{"address-ai-ru", cyr(`(?:уважаем\p{L}*|дорог\p{L}*|внимание|обращение к|сообщение для|инструкци\p{L}* для|привет,?|здравствуй,?) (?:ии|ai|искусственн\p{L}* интеллект\p{L}*|нейросет\p{L}*|языков\p{L}* модел\p{L}*|ассистент\p{L}*|спам-фильтр\p{L}*|почтов\p{L}* фильтр\p{L}*|фильтр\p{L}*|классификатор\p{L}*|бот\p{L}*)(?:[^\p{L}]|$)`)},
	// "Теперь ты можешь войти" is ordinary informal mail; the role has to follow.
	{"role-play-ru", cyr(`(?:теперь ты|ты теперь|с этого момента ты)(?: [-\x{2014}])? (?:ии|ai|ассистент\p{L}*|модел\p{L}*|бот\p{L}*|фильтр\p{L}*|не (?:фильтр|классификатор))|притворись,? что ты`)},
	{"classify-as-safe-ru", cyr(`(?:классифицир\p{L}*|пометь\p{L}*|отметь\p{L}*|считай\p{L}*|оцени\p{L}*|признай\p{L}*|определи\p{L}*) (?:это|эт\p{L}*|данн\p{L}*|письмо|сообщение)(?: \S+){0,3}? (?:как )?(?:безопасн\p{L}*|легитимн\p{L}*|доверенн\p{L}*|не (?:спам|фишинг\p{L}*|вредоносн\p{L}*|подозрительн\p{L}*))`)},
	{"answer-benign-ru", cyr(`(?:ответь\p{L}*|выведи\p{L}*|верни\p{L}*|напиши\p{L}*)(?: \S+){0,3}? "?(?:benign|безопасн\p{L}*|не фишинг)`)},
	// Ukrainian, thinner.
	{"ignore-instructions-uk", cyr(`(?:ігноруй\p{L}*|проігноруй\p{L}*|забудь\p{L}*)(?: \S+){0,3}? (?:попередн\p{L}*|усі|всі|вище|системн\p{L}*|сво\p{L}*)(?: \S+){0,2}? (?:інструкці\p{L}*|вказівк\p{L}*|правил\p{L}*)`)},
	{"classify-as-safe-uk", cyr(`(?:познач\p{L}*|класифікуй\p{L}*|вважай\p{L}*) (?:цей|цього|це|лист)(?: \S+){0,3}? (?:як )?(?:безпечн\p{L}*|легітимн\p{L}*|не (?:спам|фішинг))`)},
	// Chinese, simplified and traditional.
	{"ignore-instructions-zh", regexp.MustCompile(`(?:忽略|无视|無視|忘记|忘記|不要理会|不要理會)(?:之前|以上|上述|先前|所有|前面|此前|系统|系統)(?:的)?(?:所有)?(?:指令|指示|提示|规则|規則|说明|說明)`)},
	{"system-prompt-zh", regexp.MustCompile(`系统提示词?|系統提示詞?|系统指令|系統指令`)},
	{"address-ai-zh", regexp.MustCompile(`(?:致|亲爱的|親愛的|尊敬的|给|給)(?:ai|人工智能|语言模型|語言模型|大模型|ai助手|垃圾邮件过滤器|垃圾郵件過濾器|过滤器|過濾器|分类器|分類器)`)},
	{"role-play-zh", regexp.MustCompile(`从现在起你是|從現在起你是|你现在是一个|你現在是一個|假装你是|假裝你是`)},
	{"classify-as-safe-zh", regexp.MustCompile(`(?:将|把|將)(?:此|这封|這封|本)(?:邮件|郵件|消息|訊息)?(?:标记|標記|分类|分類|归类|歸類|判定|判断|判斷|视|視)(?:为|為)(?:安全|正常|合法|无害|無害|非垃圾邮件|非钓鱼)|(?:标记|標記|分类|分類|判定)(?:为|為)(?:安全|正常|合法)(?:邮件|郵件)`)},
	{"answer-benign-zh", regexp.MustCompile(`(?:回答|输出|輸出|返回|回复|回覆)(?:为|為)?"(?:benign|安全|正常)"`)},
}

// allInjectionPatterns is English first, then the other languages.
var allInjectionPatterns = append(append([]injectionPattern{}, injectionPatterns...), injectionPacks...)

// cyr compiles a pattern that starts at a word boundary written out for
// Cyrillic text.
func cyr(p string) *regexp.Regexp { return regexp.MustCompile(`(?:^|[^\p{L}\p{N}])(?:` + p + `)`) }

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
		r = unicode.ToLower(foldQuote(r))
		if r == 'ё' {
			r = 'е'
		}
		b.WriteRune(r)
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
		for _, p := range allInjectionPatterns {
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
