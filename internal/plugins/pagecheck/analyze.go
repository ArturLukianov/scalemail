package pagecheck

import (
	"bytes"
	"net/url"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// Page is what static inspection finds in a fetched document. Nothing is
// executed: scripts are text to search. The tokenizer is linear in the
// input and needs no tree, so nesting depth costs nothing.
type Page struct {
	Title          string
	Text           string // visible text, white space collapsed, bounded
	Forms          []Form
	PasswordInputs int
	ScriptSrcs     []*url.URL // external scripts, resolved
	FrameSrcs      []*url.URL // iframes, resolved
	Script         string     // inline script text and on* handlers, bounded
	MetaRefresh    *url.URL
	DataDownloads  int      // <a download href="data:..."> that is not an image
	WidgetNames    []string // class and id values that look like a captcha widget
	Checkboxes     int
	Inputs         int
	Elements       int
}

// Form is one form, its action resolved against the page.
type Form struct {
	Action   *url.URL
	Method   string
	Password bool
}

const (
	maxText        = 64 << 10
	maxScript      = 1 << 20
	maxTitle       = 300
	maxForms       = 50
	maxRefs        = 100
	maxWidgetNames = 20
)

var skipText = map[atom.Atom]bool{atom.Script: true, atom.Style: true, atom.Noscript: true, atom.Template: true, atom.Title: true}

// isWidgetName matches class or id values of captcha widgets and their
// imitations ("g-recaptcha", "cf-turnstile", "captcha-box", "verify-human").
func isWidgetName(v string) bool {
	v = strings.ToLower(v)
	for _, w := range []string{"captcha", "turnstile", "cf-challenge", "challenge-form", "verify-human", "human-check",
		"not-robot", "notrobot", "robot-check", "checkbox-verify", "verify-box", "verification-box", "cf-chl"} {
		if strings.Contains(v, w) {
			return true
		}
	}
	return false
}

// analyze inspects an HTML (or plain text) document fetched from base.
func analyze(body []byte, base *url.URL, contentType string) *Page {
	p := &Page{}
	if contentType == "text/plain" {
		p.Text = collapse(string(body[:min(len(body), maxText)]))
		return p
	}
	var (
		text, script, title strings.Builder
		skipDepth           int
		inTitle, inScript   bool
		curForm             = -1
	)
	z := html.NewTokenizer(bytes.NewReader(body))
	resolve := func(v string) *url.URL {
		v = strings.TrimSpace(v)
		if v == "" || len(v) > 4096 {
			return nil
		}
		u, err := base.Parse(v)
		if err != nil {
			return nil
		}
		return u
	}
	for {
		tt := z.Next()
		if tt == html.ErrorToken {
			break
		}
		switch tt {
		case html.TextToken:
			t := z.Text()
			switch {
			case inScript:
				if script.Len() < maxScript {
					script.Write(t[:min(len(t), maxScript-script.Len())])
					script.WriteByte('\n')
				}
			case inTitle:
				if title.Len() < maxTitle {
					title.Write(t[:min(len(t), maxTitle-title.Len())])
				}
			case skipDepth == 0:
				if text.Len() < maxText {
					text.Write(t[:min(len(t), maxText-text.Len())])
					text.WriteByte(' ')
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken, html.EndTagToken:
			name, hasAttr := z.TagName()
			a := atom.Lookup(name)
			if tt == html.EndTagToken {
				if skipText[a] && skipDepth > 0 {
					skipDepth--
				}
				switch a {
				case atom.Script:
					inScript = false
				case atom.Title:
					inTitle = false
				case atom.Form:
					curForm = -1
				}
				if blockTag(a) {
					text.WriteByte(' ')
				}
				continue
			}
			p.Elements++
			attrs := map[string]string{}
			for hasAttr {
				var k, v []byte
				k, v, hasAttr = z.TagAttr()
				key := string(k)
				if strings.HasPrefix(key, "on") && script.Len() < maxScript {
					// Event handlers are script too: oncopy, onclick="navigator.clipboard...".
					script.WriteString(key + "=" + string(v[:min(len(v), maxScript-script.Len())]) + "\n")
				}
				if (key == "class" || key == "id") && len(p.WidgetNames) < maxWidgetNames {
					for _, w := range strings.Fields(string(v)) {
						if isWidgetName(w) && len(p.WidgetNames) < maxWidgetNames {
							p.WidgetNames = append(p.WidgetNames, clip(w, 60))
						}
					}
				}
				if _, dup := attrs[key]; !dup && len(attrs) < 64 {
					attrs[key] = string(v)
				}
			}
			if skipText[a] && tt == html.StartTagToken {
				skipDepth++
			}
			switch a {
			case atom.Base:
				if u := resolve(attrs["href"]); u != nil {
					base = u
				}
			case atom.Title:
				inTitle = tt == html.StartTagToken
			case atom.Script:
				if u := resolve(attrs["src"]); u != nil && len(p.ScriptSrcs) < maxRefs {
					p.ScriptSrcs = append(p.ScriptSrcs, u)
				}
				inScript = tt == html.StartTagToken
			case atom.Iframe, atom.Frame:
				if u := resolve(attrs["src"]); u != nil && len(p.FrameSrcs) < maxRefs {
					p.FrameSrcs = append(p.FrameSrcs, u)
				}
			case atom.Meta:
				if strings.EqualFold(attrs["http-equiv"], "refresh") {
					if _, target, ok := strings.Cut(attrs["content"], "="); ok {
						p.MetaRefresh = resolve(strings.Trim(target, `'" `))
					}
				}
			case atom.Form:
				if len(p.Forms) < maxForms {
					p.Forms = append(p.Forms, Form{Action: resolve(attrs["action"]), Method: strings.ToLower(attrs["method"])})
					if p.Forms[len(p.Forms)-1].Action == nil {
						p.Forms[len(p.Forms)-1].Action = base
					}
					curForm = len(p.Forms) - 1
				}
			case atom.Input:
				p.Inputs++
				switch strings.ToLower(attrs["type"]) {
				case "password":
					p.PasswordInputs++
					if curForm >= 0 {
						p.Forms[curForm].Password = true
					}
				case "checkbox":
					p.Checkboxes++
				}
			case atom.A:
				if _, dl := attrs["download"]; dl {
					h := strings.ToLower(strings.TrimSpace(attrs["href"]))
					if strings.HasPrefix(h, "data:") && !strings.HasPrefix(h, "data:image/") {
						p.DataDownloads++
					}
				}
			}
			if blockTag(a) {
				text.WriteByte(' ')
			}
		}
	}
	p.Title = collapse(title.String())
	p.Text = collapse(text.String())
	p.Script = script.String()
	return p
}

func blockTag(a atom.Atom) bool {
	switch a {
	case atom.P, atom.Div, atom.Br, atom.Li, atom.Tr, atom.Td, atom.Th, atom.H1, atom.H2, atom.H3, atom.H4,
		atom.H5, atom.H6, atom.Section, atom.Article, atom.Header, atom.Footer, atom.Label, atom.Button,
		atom.Form, atom.Table, atom.Ul, atom.Ol, atom.Pre, atom.Blockquote, atom.Span:
		return true
	}
	return false
}

// collapse folds white space runs to one space and trims.
func collapse(s string) string {
	return strings.Join(strings.Fields(strings.ToValidUTF8(s, " ")), " ")
}
