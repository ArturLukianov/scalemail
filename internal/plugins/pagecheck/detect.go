package pagecheck

import (
	"fmt"
	"net/netip"
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"

	"scalemail/internal/core"
	"scalemail/internal/plugins/normalize"
)

// Rule IDs. None scores 10 or more alone; the gateway entry's max_score
// bounds the plugin as a whole.
const (
	RuleFakeCaptcha    = "PAGE-FAKE-CAPTCHA"
	RulePasteAndRun    = "PAGE-PASTE-AND-RUN"
	RuleCredentialForm = "PAGE-CREDENTIAL-FORM"
	RuleDownloadScript = "PAGE-DOWNLOAD-SCRIPT"
	RuleRedirectChain  = "PAGE-REDIRECT-CHAIN"
	RuleLLMPhishing    = "PAGE-LLM-PHISHING"
	RuleLLMInjection   = "PAGE-LLM-INJECTION"
)

var ruleInfos = []core.RuleInfo{
	{ID: RuleFakeCaptcha, Description: "A linked page imitates a captcha or human check and puts a command on the clipboard or tells the reader to paste it into the Run dialog or a terminal (ClickFix)", DefaultSeverity: core.SeverityCritical},
	{ID: RulePasteAndRun, Description: "A linked page tells the reader to open the Run dialog or a terminal and paste a command, without a captcha imitation", DefaultSeverity: core.SeverityCritical},
	{ID: RuleCredentialForm, Description: "A linked page asks for a password on a host that is not one of the organisation's, its services' or partners' domains; stronger when it names the organisation, a listed service or a well-known brand", DefaultSeverity: core.SeverityCritical},
	{ID: RuleDownloadScript, Description: "A linked page assembles a file in the browser and offers it as a download (HTML smuggling)", DefaultSeverity: core.SeverityCritical},
	{ID: RuleRedirectChain, Description: "A link redirects to another organisation's domain or to an IP address", DefaultSeverity: core.SeverityNotice},
	{ID: RuleLLMPhishing, Description: "The language model judged the visible content of a linked page to be phishing", DefaultSeverity: core.SeverityWarning},
	{ID: RuleLLMInjection, Description: "The text of a linked page addresses an AI or a filter; the page was not shown to the model", DefaultSeverity: core.SeverityWarning},
}

// Scores of the static rules.
const (
	scoreFakeCaptcha    = 7
	scorePasteAndRun    = 6
	scoreCredential     = 5
	scoreCredentialFar  = 6 // form posts to another domain
	scoreCredentialName = 7 // names the organisation, a service or a brand
	scoreDownload       = 5
	scoreRedirect       = 2
	scoreInjection      = 3
)

var (
	// The paste-and-run patterns mirror HEUR-PASTE-AND-RUN in the
	// heuristics plugin (its English, Russian and Chinese packs), which the
	// remote plugin does not import. Go's \b knows only ASCII letters, so
	// the Russian alternatives end on a non-letter explicitly.
	runDialog = regexp.MustCompile(`\b(?:win|windows)(?:\s*logo)?(?:\s*key)?\s*(?:\+|and|&|plus)\s*(?:r|x)\b|\brun (?:dialog|box|prompt|window)\b|⊞\s*\+?\s*(?:r|x)\b` +
		`|(?:win|windows)(?:\s*logo)?(?:\s*клавиш\p{L}*)?\s*(?:и|плюс)\s*(?:r|к)(?:[^\p{L}]|$)|окн\p{L}*\s+[«"']?выполнить` +
		`|win(?:dows)?\s*(?:徽标)?键?\s*(?:和|加|\+)\s*r|[“"「]运行[”"」]\s*(?:对话框|窗口)|运行对话框|[「“"]執行[」”"](?:對話方塊|視窗)`)
	terminal = regexp.MustCompile(`\b(?:terminal|powershell|command prompt|cmd(?:\.exe)?)\b` +
		`|терминал|командн\p{L}*\s+строк|终端|終端|命令提示符|命令提示字元`)
	pasteKeys = regexp.MustCompile(`\b(?:ctrl|control|cmd|command)\s*(?:\+|and)?\s*v\b|⌘\s*\+?\s*v\b|\bpaste\b` +
		`|встав(?:ьте|ить|ите|ляйте|ь)(?:[^\p{L}]|$)|ctrl\s*\+?\s*м(?:[^\p{L}]|$)|粘贴|貼上`)
	humanCheck = regexp.MustCompile(`verify (?:that )?you(?: are|'re) (?:a )?human|not a robot|captcha|human verification|verification step|prove (?:that )?you(?: are|'re) human|fix (?:the |this )?(?:display )?(?:error|issue|problem)|fix it` +
		`|не\s+робот|подтверд\p{L}*,?\s+что\s+вы\s+человек|капч|проверк\p{L}*\s+(?:на\s+робота|безопасности\s+браузера|человека)|исправ\p{L}*\s+ошибк` +
		`|不是机器人|不是機器人|人机验证|人機驗證|真人验证`)

	// captchaWords is the look of a human check: the words a captcha or a
	// Cloudflare-style interstitial shows.
	captchaWords = regexp.MustCompile(`verify (?:that )?you(?: are|'re) (?:a )?human|verify you are not a (?:robot|bot)|i'?m not a robot|i am not a robot|not a robot|human verification|verification (?:step|required|failed)|complete (?:the )?(?:verification|captcha)|\b(?:re|h)?captcha\b|are you (?:a )?(?:robot|human)|press and hold|checking (?:if|that|whether) (?:the site connection is secure|you are (?:a )?human)` +
		`|я\s+не\s+робот|вы\s+не\s+робот|подтверд\p{L}*,?\s+что\s+вы\s+(?:человек|не\s+робот)|проверк\p{L}*\s+(?:на\s+робота|что\s+вы\s+человек|человека)|капч\p{L}*` +
		`|我不是机器人|我不是機器人|人机验证|人機驗證|验证您是真人|驗證您是真人|安全验证`)

	clipboardJS = regexp.MustCompile(`navigator\s*\.\s*clipboard\s*\.\s*write(?:text)?\s*\(|\[\s*['"]clipboard['"]\s*\]|execcommand\s*\(\s*['"]copy['"]|clipboarddata\s*\.\s*setdata|addeventlistener\s*\(\s*['"]copy['"]|\boncopy=`)

	// commandLike are command lines that fetch or run code; a page that
	// shows or copies one asks the reader to run the attacker's code.
	commandLike = regexp.MustCompile(`\bpowershell(?:\.exe)?\b[^\n]{0,80}?(?:\s-(?:e|ec|enc|encodedcommand|w|windowstyle|nop|noprofile|c|command)\b|\biex\b|invoke-expression|downloadstring|invoke-webrequest|\biwr\b)|\bmshta(?:\.exe)?\s+\S|\b(?:curl|wget)\s[^\n|]{1,200}\|\s*(?:ba|z)?sh\b|\bcmd(?:\.exe)?\s+/[ck]\b|\biex\s*\(|invoke-expression|frombase64string|\bcertutil(?:\.exe)?\s+-urlcache|\bbitsadmin\b|\brundll32(?:\.exe)?\s|\bregsvr32(?:\.exe)?\s|\bconhost(?:\.exe)?\s+--headless|\bosascript\s+-e\b|base64\s+(?:-d|--decode)\s*\|\s*(?:ba|z)?sh\b`)

	jsBlob     = regexp.MustCompile(`\bblob\b|createobjecturl|mssaveoropenblob|mssaveblob`)
	jsDecode   = regexp.MustCompile(`\batob\b|fromcharcode|\buint8array\b|charcodeat`)
	jsTrigger  = regexp.MustCompile(`\.download\s*=|setattribute\s*\(\s*['"]download['"]|\.click\s*\(|mssaveoropenblob|mssaveblob|dispatchevent\s*\(\s*new\s+mouseevent`)
	base64Long = regexp.MustCompile(`[A-Za-z0-9+/]{200,}={0,2}`)
)

// realCaptcha reports whether a script or frame comes from a captcha
// provider: a page with the real widget is not an imitation.
func realCaptcha(u *url.URL) bool {
	h := strings.ToLower(u.Hostname())
	p := strings.ToLower(u.Path)
	switch {
	case (h == "www.google.com" || h == "google.com" || h == "www.gstatic.com") && strings.HasPrefix(p, "/recaptcha/"):
		return true
	case h == "www.recaptcha.net" || h == "recaptcha.net":
		return true
	case h == "hcaptcha.com" || strings.HasSuffix(h, ".hcaptcha.com"):
		return true
	case h == "challenges.cloudflare.com":
		return true
	}
	return false
}

// brand is a well-known name phishing pages imitate, with its own domains.
type brand struct {
	names   []string
	domains []string
}

var brands = []brand{
	{[]string{"microsoft", "office 365", "microsoft 365", "outlook", "onedrive", "sharepoint"},
		[]string{"microsoft.com", "microsoftonline.com", "live.com", "office.com", "outlook.com", "sharepoint.com", "office365.com"}},
	{[]string{"google", "gmail"}, []string{"google.com", "gmail.com"}},
	{[]string{"apple id", "icloud"}, []string{"apple.com", "icloud.com"}},
	{[]string{"paypal"}, []string{"paypal.com"}},
	{[]string{"amazon"}, []string{"amazon.com"}},
	{[]string{"docusign"}, []string{"docusign.com", "docusign.net"}},
	{[]string{"dropbox"}, []string{"dropbox.com"}},
	{[]string{"adobe"}, []string{"adobe.com"}},
	{[]string{"wetransfer"}, []string{"wetransfer.com"}},
	{[]string{"dhl"}, []string{"dhl.com"}},
	{[]string{"linkedin"}, []string{"linkedin.com"}},
	{[]string{"facebook", "instagram"}, []string{"facebook.com", "instagram.com"}},
	{[]string{"netflix"}, []string{"netflix.com"}},
}

// listed is what the company context and the settings say is ours or
// trusted, as registrable domains, and the names worth imitating.
type listed struct {
	domains map[string]bool
	names   []nameRef // organisation, service and partner names, and brands
}

type nameRef struct {
	name    string // lower case
	label   string // for the evidence
	domains map[string]bool
}

func newListed(org *core.OrgContext, skip []string) *listed {
	l := &listed{domains: map[string]bool{}}
	add := func(ds []string, into map[string]bool) {
		for _, d := range ds {
			if r, ok := registrable(d); ok {
				into[r] = true
			}
		}
	}
	add(skip, l.domains)
	for _, b := range brands {
		ds := map[string]bool{}
		add(b.domains, ds)
		for _, n := range b.names {
			l.names = append(l.names, nameRef{name: n, label: "brand " + n, domains: ds})
		}
	}
	if org == nil {
		return l
	}
	add(org.Domains, l.domains)
	add(org.TrustedDomains, l.domains)
	own := map[string]bool{}
	add(org.Domains, own)
	if n := strings.ToLower(strings.TrimSpace(org.Name)); len(n) >= 4 {
		l.names = append(l.names, nameRef{name: n, label: "the organisation name " + org.Name, domains: own})
	}
	for _, s := range org.Services {
		ds := map[string]bool{}
		add(s.Domains, ds)
		add(s.Domains, l.domains)
		if n := strings.ToLower(strings.TrimSpace(s.Name)); len(n) >= 4 {
			l.names = append(l.names, nameRef{name: n, label: "the listed service " + s.Name, domains: ds})
		}
	}
	for _, p := range org.Partners {
		ds := map[string]bool{}
		add(p.Domains, ds)
		add(p.Domains, l.domains)
		if n := strings.ToLower(strings.TrimSpace(p.Name)); len(n) >= 4 {
			l.names = append(l.names, nameRef{name: n, label: "the partner " + p.Name, domains: ds})
		}
	}
	return l
}

// has reports whether host belongs to a listed domain.
func (l *listed) has(host string) bool {
	r, ok := registrable(host)
	return ok && l.domains[r]
}

// namedOnForeignHost returns the first organisation, service, partner or
// brand name in text when host is not one of that name's domains.
func (l *listed) namedOnForeignHost(text, host string) (string, bool) {
	r, _ := registrable(host)
	for _, n := range l.names {
		if n.domains[r] {
			continue
		}
		if containsWord(text, n.name) {
			return n.label, true
		}
	}
	return "", false
}

// isBrandHost reports whether host belongs to a well-known brand.
func isBrandHost(host string) bool {
	r, ok := registrable(host)
	if !ok {
		return false
	}
	for _, b := range brands {
		for _, d := range b.domains {
			if d == r {
				return true
			}
		}
	}
	return false
}

func containsWord(text, w string) bool {
	for i := 0; ; {
		j := strings.Index(text[i:], w)
		if j < 0 {
			return false
		}
		s, e := i+j, i+j+len(w)
		if (s == 0 || !isWordByte(text[s-1])) && (e == len(text) || !isWordByte(text[e])) {
			return true
		}
		i = s + 1
	}
}

func isWordByte(c byte) bool {
	return c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '_'
}

// registrable returns the ASCII registrable domain of a host, or the IP
// address itself for an address literal.
func registrable(host string) (string, bool) {
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		return ip.String(), true
	}
	_, a, ok := normalize.Domain(host)
	if !ok {
		return "", false
	}
	r, err := publicsuffix.EffectiveTLDPlusOne(a)
	if err != nil {
		return a, true
	}
	return r, true
}

func isIPHost(host string) bool {
	_, err := netip.ParseAddr(strings.Trim(host, "[]"))
	return err == nil
}

// verdict is what one page gave.
type verdict struct {
	findings []pageFinding
	unknown  bool // empty or script-only: nothing to judge
}

type pageFinding struct {
	rule     string
	score    int
	title    string
	evidence string
}

// judgeContext is what the rules need besides the page.
type judgeContext struct {
	listed *listed
	// senderDomain is the registrable From domain when the mail passed
	// DMARC and no domain-age finding fired: a credential form on the
	// sender's own domain is then the sender's own login page.
	senderDomain string
}

// judge applies the static rules to one fetched page. extScript is the
// text of external scripts fetched with fetch_scripts.
func judge(r *Result, pg *Page, extScript string, jc judgeContext) verdict {
	var v verdict
	final, _ := url.Parse(r.FinalURL)
	host := ""
	if final != nil {
		host = final.Hostname()
	}
	text := strings.ToLower(pg.Title + "\n" + pg.Text)
	script := strings.ToLower(pg.Script + "\n" + extScript)
	where := clip(r.FinalURL, 200)

	// ClickFix: a captcha imitation with a clipboard write or run steps.
	real := false
	for _, u := range append(append([]*url.URL{}, pg.ScriptSrcs...), pg.FrameSrcs...) {
		if realCaptcha(u) {
			real = true
		}
	}
	dressed := !real && (captchaWords.MatchString(text) || len(pg.WidgetNames) > 0)
	clipW := clipboardJS.MatchString(script)
	run, paste := runDialog.FindString(text), pasteKeys.FindString(text)
	runSteps := paste != "" && (run != "" || (terminal.MatchString(text) && humanCheck.MatchString(text)))
	cmd := commandLike.FindString(script)
	if cmd == "" {
		cmd = commandLike.FindString(text)
	}
	var signs []string
	if clipW {
		signs = append(signs, "script writes to the clipboard")
	}
	if run != "" {
		signs = append(signs, fmt.Sprintf("%q", run))
	}
	if paste != "" && (run != "" || runSteps) {
		signs = append(signs, fmt.Sprintf("%q", paste))
	}
	if cmd != "" {
		signs = append(signs, fmt.Sprintf("command %q", clip200(cmd)))
	}
	switch {
	case dressed && (clipW || runSteps || run != ""):
		what := firstNonEmpty(captchaWords.FindString(text), "captcha widget "+strings.Join(pg.WidgetNames, " "))
		v.findings = append(v.findings, pageFinding{RuleFakeCaptcha, scoreFakeCaptcha,
			"Linked page is a fake captcha that has the reader run a command (ClickFix)",
			fmt.Sprintf("%s: imitates a human check (%q, no real captcha script) and %s", where, clip200(what), strings.Join(signs, ", "))})
	case runSteps || (clipW && run != ""):
		v.findings = append(v.findings, pageFinding{RulePasteAndRun, scorePasteAndRun,
			"Linked page tells the reader to paste and run a command",
			fmt.Sprintf("%s: %s", where, strings.Join(signs, ", "))})
	}

	// Credential form on a host that is not ours, a service's or a brand's own.
	if pg.PasswordInputs > 0 && host != "" && !jc.listed.has(host) && !isBrandHost(host) {
		hr, _ := registrable(host)
		if jc.senderDomain == "" || hr != jc.senderDomain {
			score, why := scoreCredential, "asks for a password"
			for _, f := range pg.Forms {
				if f.Password && f.Action != nil && f.Action.Hostname() != "" {
					if ar, _ := registrable(f.Action.Hostname()); ar != hr {
						score, why = scoreCredentialFar, fmt.Sprintf("asks for a password and posts it to %s", clip(f.Action.Hostname(), 100))
					}
				}
			}
			title := "Linked page asks for a password"
			if name, ok := jc.listed.namedOnForeignHost(text, host); ok {
				score = scoreCredentialName
				why += ", names " + name + " but is not on its domain"
				title = "Linked page imitates a known sign-in page"
			}
			v.findings = append(v.findings, pageFinding{RuleCredentialForm, score, title, fmt.Sprintf("%s %s", where, why)})
		}
	}

	// HTML smuggling: a file built in the browser and handed out.
	if (jsBlob.MatchString(script) && (jsDecode.MatchString(script) || base64Long.MatchString(pg.Script+extScript)) && jsTrigger.MatchString(script)) || pg.DataDownloads > 0 {
		v.findings = append(v.findings, pageFinding{RuleDownloadScript, scoreDownload,
			"Linked page assembles a file in the browser (HTML smuggling)",
			fmt.Sprintf("%s: script builds a Blob from decoded data and starts a download, or a data: link offers a download", where)})
	}

	// Redirects to another organisation or to an address.
	hops := append([]string{}, r.Chain...)
	if pg.MetaRefresh != nil {
		hops = append(hops, pg.MetaRefresh.String())
	}
	var prev string
	var cross []string
	for i, h := range hops {
		u, err := url.Parse(h)
		if err != nil {
			continue
		}
		reg, _ := registrable(u.Hostname())
		if i > 0 && (reg != prev || isIPHost(u.Hostname())) {
			cross = append(cross, clip(u.Hostname(), 100))
		}
		prev = reg
	}
	if len(cross) > 0 {
		var hostsChain []string
		for _, h := range hops {
			if u, err := url.Parse(h); err == nil {
				hostsChain = append(hostsChain, clip(u.Hostname(), 100))
			}
		}
		v.findings = append(v.findings, pageFinding{RuleRedirectChain, scoreRedirect,
			"Link redirects to another domain",
			"redirects through " + strings.Join(hostsChain, " -> ")})
	}

	if len(pg.Text) < 40 && pg.PasswordInputs == 0 {
		v.unknown = true
	}
	return v
}

func clip200(s string) string { return clip(s, 200) }

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if strings.TrimSpace(s) != "" {
			return s
		}
	}
	return ""
}
