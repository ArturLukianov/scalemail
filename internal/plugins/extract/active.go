package extract

import (
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// activeInfo is what static inspection finds about the active content of
// an HTML or SVG document: scripts, and in them the building blocks of HTML
// smuggling (a file assembled in the browser and handed to the user as a
// download), clipboard writes (ClickFix pages) and redirects. Nothing is
// executed: the script text is only searched for these names, after undoing
// the simplest obfuscation (split strings, escapes).
type activeInfo struct {
	Scripts        int    // <script> elements (inline or with src)
	Handlers       int    // on* event handler attributes
	JSURLs         int    // javascript: / vbscript: in link and source attributes
	MetaRefresh    string // target of <meta http-equiv="refresh">
	DataDownloads  int    // <a href="data:..." download>, not an image
	Blob           int
	ObjectURL      int
	Decode         int
	Download       int
	Eval           int
	Clipboard      int
	Redirect       int
	Obfuscation    int
	Base64Max      int // decoded size of the longest base64 run in scripts and data: URLs
	LetterRefs     int // numeric character references that encode letters or digits
	Truncated      bool
	scriptTextSize int
}

const (
	maxScriptText = 4 << 20
	minBase64Run  = 64
)

var (
	jsEscape   = regexp.MustCompile(`\\x([0-9A-Fa-f]{2})|\\u([0-9A-Fa-f]{4})`)
	jsConcat   = regexp.MustCompile(`["'` + "`" + `]\s*\+\s*["'` + "`" + `]`)
	jsBracket  = regexp.MustCompile(`\[\s*["'][A-Za-z_$][\w$]*["']\s*\]`)
	jsBlob     = regexp.MustCompile(`\bBlob\b|msSaveOrOpenBlob|msSaveBlob`)
	jsObjURL   = regexp.MustCompile(`createObjectURL`)
	jsDecode   = regexp.MustCompile(`\batob\b|fromCharCode|\bUint8Array\b|charCodeAt|base64ToArrayBuffer`)
	jsDownload = regexp.MustCompile(`\bdownload\b|\.click\s*\(|dispatchEvent\s*\(\s*new\s+MouseEvent|msSaveOrOpenBlob|msSaveBlob`)
	jsEval     = regexp.MustCompile(`\beval\s*\(|\bFunction\s*\(|setTimeout\s*\(\s*["']|setInterval\s*\(\s*["']|document\.write`)
	jsClip     = regexp.MustCompile(`clipboard\s*\.\s*writeText|execCommand\s*\(\s*["']copy|clipboardData\s*\.\s*setData|navigator\s*\.\s*clipboard`)
	jsRedirect = regexp.MustCompile(`\blocation\s*(?:\.\s*href\s*)?=[^=]|\blocation\s*\.\s*(?:replace|assign)\s*\(|\["location"\]\s*=[^=]`)
	b64Run     = regexp.MustCompile(`[A-Za-z0-9+/]{64,}={0,2}`)
	numRef     = regexp.MustCompile(`&#(?:[xX]([0-9A-Fa-f]{1,6})|([0-9]{1,7}));?`)
)

// analyzeActive inspects HTML or SVG source. It works on tokens, not a
// tree, so that nesting depth costs nothing, and is linear in the input.
func analyzeActive(src string) activeInfo {
	var info activeInfo
	var script strings.Builder
	addScript := func(s string) {
		if script.Len()+len(s) > maxScriptText {
			info.Truncated = true
			s = s[:max(0, maxScriptText-script.Len())]
		}
		script.WriteString(s)
		script.WriteByte('\n')
	}
	z := html.NewTokenizer(strings.NewReader(src))
	inScript := false
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		switch tt {
		case html.TextToken:
			if inScript {
				addScript(string(z.Text()))
			}
		case html.EndTagToken:
			name, _ := z.TagName()
			if atom.Lookup(name) == atom.Script {
				inScript = false
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			tok := z.Token()
			if tok.DataAtom == atom.Script || strings.EqualFold(tok.Data, "script") {
				info.Scripts++
				inScript = tt == html.StartTagToken
			}
			var href string
			hasDownload := false
			for _, a := range tok.Attr {
				key := strings.ToLower(a.Key)
				val := strings.TrimSpace(a.Val)
				switch {
				case strings.HasPrefix(key, "on") && len(key) > 2 && val != "":
					info.Handlers++
					addScript(val)
				case key == "href" || key == "src" || key == "action" || key == "formaction" || key == "data" || key == "xlink:href":
					lower := strings.ToLower(val)
					if strings.HasPrefix(lower, "javascript:") || strings.HasPrefix(lower, "vbscript:") {
						info.JSURLs++
						addScript(val[strings.IndexByte(val, ':')+1:])
					}
					if key == "href" || key == "xlink:href" {
						href = val
					}
				case key == "download":
					hasDownload = true
				case key == "http-equiv" && strings.EqualFold(val, "refresh"):
					for _, b := range tok.Attr {
						if strings.EqualFold(b.Key, "content") {
							c := b.Val
							if i := strings.Index(strings.ToLower(c), "url="); i >= 0 {
								info.MetaRefresh = clip(strings.Trim(c[i+4:], `'" `), 512)
							} else if info.MetaRefresh == "" {
								info.MetaRefresh = "(reload)"
							}
						}
					}
				}
			}
			lower := strings.ToLower(href)
			if strings.HasPrefix(lower, "data:") {
				if hasDownload && !strings.HasPrefix(lower, "data:image/") {
					info.DataDownloads++
				}
				if _, payload, ok := strings.Cut(href, ","); ok {
					info.Base64Max = max(info.Base64Max, longestBase64(payload))
				}
			}
		}
	}
	info.LetterRefs = letterRefs(src)
	js := script.String()
	info.scriptTextSize = len(js)
	if js == "" {
		return info
	}
	info.Base64Max = max(info.Base64Max, longestBase64(js))
	// Undo the cheap obfuscation before looking for names: escapes, then
	// strings split and joined with +. Each undone step counts.
	js = jsEscape.ReplaceAllStringFunc(js, func(m string) string {
		info.Obfuscation++
		n, err := strconv.ParseUint(m[2:], 16, 32)
		if err != nil || n >= 0x80 {
			return m
		}
		return string(rune(n))
	})
	joins := jsConcat.FindAllStringIndex(js, -1)
	info.Obfuscation += len(joins)
	js = jsConcat.ReplaceAllString(js, "")
	info.Obfuscation += len(jsBracket.FindAllStringIndex(js, -1))
	info.Blob = len(jsBlob.FindAllStringIndex(js, -1))
	info.ObjectURL = len(jsObjURL.FindAllStringIndex(js, -1))
	info.Decode = len(jsDecode.FindAllStringIndex(js, -1))
	info.Download = len(jsDownload.FindAllStringIndex(js, -1))
	info.Eval = len(jsEval.FindAllStringIndex(js, -1))
	info.Clipboard = len(jsClip.FindAllStringIndex(js, -1))
	info.Redirect = len(jsRedirect.FindAllStringIndex(js, -1))
	return info
}

// longestBase64 is the decoded size of the longest base64 run in s.
func longestBase64(s string) int {
	best := 0
	for _, loc := range b64Run.FindAllStringIndex(s, -1) {
		best = max(best, (loc[1]-loc[0])*3/4)
	}
	return best
}

// letterRefs counts numeric character references that stand for ASCII
// letters or digits. Mail writers encode quotes, dashes and non-ASCII
// characters this way; writing plain letters as &#86; only serves to hide
// words from a filter that reads the source.
func letterRefs(src string) int {
	n := 0
	for _, m := range numRef.FindAllStringSubmatch(src, 100000) {
		var v uint64
		var err error
		if m[1] != "" {
			v, err = strconv.ParseUint(m[1], 16, 32)
		} else {
			v, err = strconv.ParseUint(m[2], 10, 32)
		}
		if err == nil && (v >= 'a' && v <= 'z' || v >= 'A' && v <= 'Z' || v >= '0' && v <= '9') {
			n++
		}
	}
	return n
}

// attrs renders the findings as artifact attributes; zero counts are left
// out so that ordinary documents carry none of them.
func (a activeInfo) attrs(into map[string]string) {
	set := func(k string, n int) {
		if n > 0 {
			into[k] = strconv.Itoa(n)
		}
	}
	set("scripts", a.Scripts)
	set("event_handlers", a.Handlers)
	set("javascript_urls", a.JSURLs)
	set("data_downloads", a.DataDownloads)
	if a.scriptTextSize > 0 {
		set("js_blob", a.Blob)
		set("js_object_url", a.ObjectURL)
		set("js_decode", a.Decode)
		set("js_download", a.Download)
		set("js_eval", a.Eval)
		set("js_clipboard", a.Clipboard)
		set("js_redirect", a.Redirect)
		set("js_obfuscation", a.Obfuscation)
	}
	if a.Base64Max >= minBase64Run*3/4 {
		set("base64_max", a.Base64Max)
	}
	set("letter_refs", a.LetterRefs)
	if a.MetaRefresh != "" {
		into["meta_refresh"] = sanitize(a.MetaRefresh, 512)
	}
	if a.Truncated {
		into["scan_truncated"] = "true"
	}
}
