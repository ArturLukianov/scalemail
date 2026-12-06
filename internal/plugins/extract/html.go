package extract

import (
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"
)

// htmlLink is a URL-bearing attribute found in an HTML part.
type htmlLink struct {
	URL    string // attribute value as written (entities decoded)
	Text   string // visible link text, for <a> and <area>
	Tag    string // element name, e.g. "a", "img", "form"
	Hidden bool   // inside an element the reader does not see
}

// htmlResult is everything taken from one HTML part in a single pass, so
// that extract-mime and extract-urls agree on what is visible.
type htmlResult struct {
	Text           string // visible text, block elements on their own lines
	Truncated      bool
	Hidden         string // text the reader does not see (display:none, zero size, white on white)
	Base           string // <base href>, for resolving relative links
	Links          []htmlLink
	Forms          int
	PasswordFields int
	// Flat is set when the tree could not be built (the parser refuses more
	// than 512 open elements) and the part was read token by token: links
	// and text are complete, hidden text is not detected.
	Flat bool
}

const (
	maxHiddenText = 4 << 10
	maxLinkText   = 256
	maxLinks      = 2000
)

var skipText = map[atom.Atom]bool{
	atom.Script: true, atom.Style: true, atom.Head: true, atom.Title: true,
	atom.Template: true,
}

var blockElems = map[atom.Atom]bool{
	atom.Address: true, atom.Article: true, atom.Aside: true, atom.Blockquote: true,
	atom.Br: true, atom.Dd: true, atom.Div: true, atom.Dl: true, atom.Dt: true,
	atom.Fieldset: true, atom.Figcaption: true, atom.Figure: true, atom.Footer: true,
	atom.Form: true, atom.H1: true, atom.H2: true, atom.H3: true, atom.H4: true,
	atom.H5: true, atom.H6: true, atom.Header: true, atom.Hr: true, atom.Li: true,
	atom.Main: true, atom.Nav: true, atom.Ol: true, atom.P: true, atom.Pre: true,
	atom.Section: true, atom.Table: true, atom.Td: true, atom.Th: true, atom.Tr: true,
	atom.Ul: true, atom.Body: true, atom.Html: true, atom.Center: true,
}

// textBuf collapses white space the way a browser does and keeps at most
// max bytes.
type textBuf struct {
	b         strings.Builder
	max       int
	space, nl bool
	full      bool
}

func (t *textBuf) text(s string) {
	if len(s) > 0 && isSpaceByte(s[0]) {
		t.space = true
	}
	for i, f := range strings.Fields(s) {
		if i > 0 {
			t.space = true
		}
		if t.b.Len() > 0 {
			switch {
			case t.nl:
				t.write("\n")
			case t.space:
				t.write(" ")
			}
		}
		t.nl, t.space = false, false
		t.write(f)
	}
	if len(s) > 0 && isSpaceByte(s[len(s)-1]) {
		t.space = true
	}
}

func (t *textBuf) block() { t.nl = true }

func (t *textBuf) write(s string) {
	if t.full {
		return
	}
	if t.b.Len()+len(s) > t.max {
		t.b.WriteString(clip(s, t.max-t.b.Len()))
		t.full = true
		return
	}
	t.b.WriteString(s)
}

func isSpaceByte(c byte) bool { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' }

type htmlFrame struct {
	n      *html.Node
	exit   bool
	hidden bool
	color  string
	bg     string
	link   int // index into Links of the enclosing <a>, or -1
}

// analyzeHTML reduces HTML to visible text and collects links, forms and
// hidden text. It walks the tree without recursion because attackers control
// the nesting depth.
func analyzeHTML(src string, maxText int) htmlResult {
	var res htmlResult
	doc, err := html.Parse(strings.NewReader(src))
	if err != nil {
		return analyzeHTMLFlat(src, maxText)
	}
	vis := &textBuf{max: maxText}
	hid := &textBuf{max: maxHiddenText}
	linkText := map[int]*textBuf{}
	linkAlt := map[int]string{}

	stack := []htmlFrame{{n: doc, bg: "#ffffff", link: -1}}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		n := f.n

		if f.exit {
			if blockElems[n.DataAtom] {
				vis.block()
				hid.block()
			}
			if (n.DataAtom == atom.A || n.DataAtom == atom.Area) && f.link >= 0 {
				if tb := linkText[f.link]; tb != nil {
					res.Links[f.link].Text = tb.b.String()
				}
				if res.Links[f.link].Text == "" {
					res.Links[f.link].Text = linkAlt[f.link]
				}
			}
			continue
		}

		switch n.Type {
		case html.TextNode:
			if f.hidden {
				hid.text(n.Data)
			} else {
				vis.text(n.Data)
			}
			if f.link >= 0 {
				tb := linkText[f.link]
				if tb == nil {
					tb = &textBuf{max: maxLinkText}
					linkText[f.link] = tb
				}
				tb.text(n.Data)
			}
			continue
		case html.ElementNode:
		case html.DocumentNode:
			for c := n.LastChild; c != nil; c = c.PrevSibling {
				stack = append(stack, htmlFrame{n: c, hidden: f.hidden, color: f.color, bg: f.bg, link: f.link})
			}
			continue
		default:
			continue
		}

		child := f
		child.exit = false
		hiddenHere, color, bg := elementStyle(n)
		if hiddenHere {
			child.hidden = true
		}
		if color != "" {
			child.color = color
		}
		if bg != "" {
			child.bg = bg
		}
		if child.color != "" && child.color == child.bg {
			child.hidden = true
		}

		if i := res.collect(n, child.hidden); i >= 0 {
			child.link = i
		}
		if n.DataAtom == atom.Img && f.link >= 0 && linkAlt[f.link] == "" {
			linkAlt[f.link] = clip(strings.Join(strings.Fields(attr(n, "alt")), " "), maxLinkText)
		}

		if blockElems[n.DataAtom] {
			vis.block()
			hid.block()
		}
		stack = append(stack, htmlFrame{n: n, exit: true, link: child.link})
		if skipText[n.DataAtom] {
			// Still look inside <head> for <base> and <meta refresh>.
			if n.DataAtom == atom.Head {
				for c := n.LastChild; c != nil; c = c.PrevSibling {
					if c.Type == html.ElementNode {
						res.collect(c, true)
					}
				}
			}
			continue
		}
		for c := n.LastChild; c != nil; c = c.PrevSibling {
			stack = append(stack, htmlFrame{n: c, hidden: child.hidden, color: child.color, bg: child.bg, link: child.link})
		}
	}
	res.Text = vis.b.String()
	res.Truncated = vis.full
	res.Hidden = hid.b.String()
	return res
}

// analyzeHTMLFlat is the fallback for HTML the tree builder refuses. Deep
// nesting is cheap to produce, so it must not hide the links.
func analyzeHTMLFlat(src string, maxText int) htmlResult {
	res := htmlResult{Flat: true}
	vis := &textBuf{max: maxText}
	var linkText *textBuf
	anchor := -1
	skip := 0
	z := html.NewTokenizer(strings.NewReader(src))
	for {
		switch z.Next() {
		case html.ErrorToken:
			if anchor >= 0 && linkText != nil {
				res.Links[anchor].Text = linkText.b.String()
			}
			res.Text = vis.b.String()
			res.Truncated = vis.full
			return res
		case html.TextToken:
			if skip == 0 {
				txt := string(z.Text())
				vis.text(txt)
				if anchor >= 0 {
					linkText.text(txt)
				}
			}
		case html.StartTagToken, html.SelfClosingTagToken:
			tok := z.Token()
			if skipText[tok.DataAtom] && tok.DataAtom != atom.Head {
				skip++
			}
			if blockElems[tok.DataAtom] {
				vis.block()
			}
			n := &html.Node{Type: html.ElementNode, Data: tok.Data, DataAtom: tok.DataAtom, Attr: tok.Attr}
			if i := res.collect(n, false); i >= 0 {
				if anchor >= 0 {
					res.Links[anchor].Text = linkText.b.String()
				}
				anchor, linkText = i, &textBuf{max: maxLinkText}
			}
		case html.EndTagToken:
			tok := z.Token()
			if skipText[tok.DataAtom] && tok.DataAtom != atom.Head && skip > 0 {
				skip--
			}
			if blockElems[tok.DataAtom] {
				vis.block()
			}
			if (tok.DataAtom == atom.A || tok.DataAtom == atom.Area) && anchor >= 0 {
				res.Links[anchor].Text = linkText.b.String()
				anchor = -1
			}
		}
	}
}

var cssURL = regexp.MustCompile(`(?i)url\(\s*['"]?([^'")\s]+)['"]?\s*\)`)

// collect records the URL-bearing attributes, forms and password fields of
// one element. It returns the index of the link of an <a> or <area>, which
// then collects the visible text, or -1.
func (r *htmlResult) collect(n *html.Node, hidden bool) (anchor int) {
	anchor = -1
	add := func(v string) int {
		v = strings.TrimSpace(v)
		if v == "" || len(r.Links) >= maxLinks {
			return -1
		}
		r.Links = append(r.Links, htmlLink{URL: v, Tag: n.Data, Hidden: hidden})
		return len(r.Links) - 1
	}
	switch n.DataAtom {
	case atom.Base:
		if r.Base == "" {
			r.Base = strings.TrimSpace(attr(n, "href"))
		}
		return anchor
	case atom.A, atom.Area:
		anchor = add(attr(n, "href"))
	case atom.Link:
		add(attr(n, "href"))
	case atom.Form:
		r.Forms++
		add(attr(n, "action"))
	case atom.Input:
		if strings.EqualFold(strings.TrimSpace(attr(n, "type")), "password") {
			r.PasswordFields++
		}
		add(attr(n, "formaction"))
	case atom.Button:
		add(attr(n, "formaction"))
	case atom.Object:
		add(attr(n, "data"))
	case atom.Meta:
		if strings.EqualFold(attr(n, "http-equiv"), "refresh") {
			c := attr(n, "content")
			if i := strings.Index(strings.ToLower(c), "url="); i >= 0 {
				add(strings.Trim(c[i+4:], `'" `))
			}
		}
	}
	if v := attr(n, "src"); v != "" {
		add(v)
	}
	if v := attr(n, "background"); v != "" {
		add(v)
	}
	if st := attr(n, "style"); st != "" {
		for _, m := range cssURL.FindAllStringSubmatch(st, 10) {
			add(m[1])
		}
	}
	return anchor
}

func attr(n *html.Node, key string) string {
	for _, a := range n.Attr {
		if a.Namespace == "" && a.Key == key {
			return a.Val
		}
	}
	return ""
}

// elementStyle says whether an element hides its content and which text and
// background colours it sets. Only inline styles and presentational
// attributes count: mail clients drop most <style> rules anyway, and this is
// about text hidden on purpose, which uses the simple tricks.
func elementStyle(n *html.Node) (hidden bool, color, bg string) {
	if _, ok := attrOK(n, "hidden"); ok {
		hidden = true
	}
	if n.DataAtom == atom.Font {
		color = normColor(attr(n, "color"))
		if s := strings.TrimSpace(attr(n, "size")); s == "0" {
			hidden = true
		}
	}
	bg = normColor(attr(n, "bgcolor"))
	for _, decl := range strings.Split(attr(n, "style"), ";") {
		k, v, ok := strings.Cut(decl, ":")
		if !ok {
			continue
		}
		k = strings.ToLower(strings.TrimSpace(k))
		v = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(strings.TrimSpace(v), "!important")))
		switch k {
		case "display":
			hidden = hidden || v == "none"
		case "visibility":
			hidden = hidden || v == "hidden" || v == "collapse"
		case "opacity":
			if f, err := strconv.ParseFloat(v, 64); err == nil && f < 0.1 {
				hidden = true
			}
		case "font-size", "max-height", "height", "width", "max-width":
			if tinyLength(v, k == "font-size") {
				hidden = true
			}
		case "color":
			color = normColor(v)
		case "background-color", "background":
			if c := normColor(v); c != "" {
				bg = c
			}
		}
	}
	return hidden, color, bg
}

func attrOK(n *html.Node, key string) (string, bool) {
	for _, a := range n.Attr {
		if a.Namespace == "" && a.Key == key {
			return a.Val, true
		}
	}
	return "", false
}

// tinyLength reports lengths that make content invisible: zero for boxes,
// below 2px for fonts.
func tinyLength(v string, font bool) bool {
	v = strings.TrimSpace(v)
	num := strings.TrimRightFunc(v, func(r rune) bool { return r >= 'a' && r <= 'z' || r == '%' })
	unit := v[len(num):]
	f, err := strconv.ParseFloat(strings.TrimSpace(num), 64)
	if err != nil {
		return false
	}
	if f <= 0 {
		return true
	}
	return font && (unit == "px" || unit == "pt") && f < 2
}

var namedColors = map[string]string{
	"white": "#ffffff", "black": "#000000", "red": "#ff0000", "blue": "#0000ff",
	"green": "#008000", "gray": "#808080", "grey": "#808080", "silver": "#c0c0c0",
	"yellow": "#ffff00",
}

var rgbColor = regexp.MustCompile(`^rgba?\(\s*(\d{1,3})\s*,\s*(\d{1,3})\s*,\s*(\d{1,3})\s*(?:,\s*([\d.]+)\s*)?\)$`)

// normColor brings the colour notations used for white-on-white tricks to
// one form, "#rrggbb". Anything else gives "".
func normColor(v string) string {
	v = strings.ToLower(strings.TrimSpace(v))
	if f := strings.Fields(v); len(f) > 0 {
		v = f[0] // "background: #fff url(...)" shorthand
	}
	if c, ok := namedColors[v]; ok {
		return c
	}
	if m := rgbColor.FindStringSubmatch(v); m != nil {
		if m[4] != "" {
			if a, err := strconv.ParseFloat(m[4], 64); err == nil && a < 1 {
				return ""
			}
		}
		out := "#"
		for _, s := range m[1:4] {
			n, _ := strconv.Atoi(s)
			if n > 255 {
				return ""
			}
			out += strconv.FormatInt(int64(n)+0x100, 16)[1:]
		}
		return out
	}
	if strings.HasPrefix(v, "#") {
		h := v[1:]
		if len(h) == 3 {
			h = string([]byte{h[0], h[0], h[1], h[1], h[2], h[2]})
		}
		if len(h) == 6 && strings.Trim(h, "0123456789abcdef") == "" {
			return "#" + h
		}
	}
	return ""
}
