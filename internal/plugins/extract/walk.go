package extract

import (
	"bufio"
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"io"
	"math"
	"mime"
	"mime/quotedprintable"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/emersion/go-message/charset"
	"github.com/emersion/go-message/textproto"
	htmlcharset "golang.org/x/net/html/charset"
	"golang.org/x/text/encoding/charmap"
)

// part is one leaf of the MIME tree as the walker hands it to a plugin.
type part struct {
	Path        string // IMAP-style section number, "1", "1.2", ...
	Depth       int
	Header      textproto.Header
	MediaType   string // lower case, e.g. "text/plain"
	Params      map[string]string
	Disposition string // lower case, "" when absent
	Filename    string // sanitized; "" when the part has no name
	Embedded    bool   // inside a message/rfc822 part (a forwarded message)
	Body        io.Reader
}

// isBodyText says whether the part is a body the reader sees, as opposed to
// a file attached to the message.
func (p *part) isBodyText() bool {
	return p.Disposition != "attachment" && p.Filename == "" &&
		(p.MediaType == "text/plain" || p.MediaType == "text/html")
}

// name is the file name, or a stable placeholder for unnamed parts so that
// locations like "attachment:<name>" stay unambiguous.
func (p *part) name() string {
	if p.Filename != "" {
		return p.Filename
	}
	return "unnamed-part-" + p.Path
}

type walker struct {
	ctx   context.Context
	lim   Limits
	probs *problems
	visit func(*part) error
	parts int
	stop  bool
}

var errStop = errors.New("stop walking")

// walk parses raw and calls visit for every leaf part in order. Broken
// structure is recorded in probs and the walk carries on with what can be
// read; only a cancelled context or an error from visit ends it with an
// error. It returns the top-level header.
func walk(ctx context.Context, raw []byte, lim Limits, probs *problems, visit func(*part) error) (textproto.Header, error) {
	w := &walker{ctx: ctx, lim: lim, probs: probs, visit: visit}
	h, body := w.readTopHeader(raw)
	err := w.entity(h, body, 0, "", false, true, false)
	if errors.Is(err, errStop) {
		err = nil
	}
	return h, err
}

// readTopHeader parses the message header. Spam often has header lines that
// a strict parser refuses; then the bad lines are dropped and the rest is
// parsed again, so that one broken line does not hide the whole message.
func (w *walker) readTopHeader(raw []byte) (textproto.Header, io.Reader) {
	h, br, err := readHeader(bytes.NewReader(raw), w.lim.MaxHeaderBytes)
	if err == nil {
		return h, br
	}
	w.probs.add(RuleMalformedMIME, "header: %v", err)
	head, body := splitHeader(raw)
	if int64(len(head)) > w.lim.MaxHeaderBytes {
		w.probs.add(RuleLimitReached, "header larger than max_header_bytes=%d", w.lim.MaxHeaderBytes)
		head = head[:w.lim.MaxHeaderBytes]
	}
	cleaned := cleanHeader(head)
	h, _, err = readHeader(bytes.NewReader(cleaned), math.MaxInt64)
	if err != nil {
		return textproto.Header{}, bytes.NewReader(body)
	}
	return h, bytes.NewReader(body)
}

func (w *walker) entity(h textproto.Header, body io.Reader, depth int, path string, embedded, root, inDigest bool) error {
	if err := w.ctx.Err(); err != nil {
		return err
	}
	w.parts++
	if w.parts > w.lim.MaxParts {
		w.probs.add(RuleLimitReached, "more than max_parts=%d MIME parts; the rest was not examined", w.lim.MaxParts)
		return errStop
	}

	mediaType, params := contentType(h, inDigest, w.probs, path)

	switch {
	case strings.HasPrefix(mediaType, "multipart/"):
		if depth >= w.lim.MaxDepth {
			w.probs.add(RuleTooDeep, "part %s: multipart nested deeper than max_depth=%d", orRoot(path), w.lim.MaxDepth)
			return nil
		}
		boundary := params["boundary"]
		if boundary == "" {
			w.probs.add(RuleMalformedMIME, "part %s: %s without boundary, read as text", orRoot(path), mediaType)
			return w.leaf(h, body, depth, leafPath(path, root), "text/plain", map[string]string{}, embedded)
		}
		mr := textproto.NewMultipartReader(body, boundary)
		n := 0
		for {
			p, err := mr.NextPart()
			if err == io.EOF {
				break
			}
			if err != nil {
				w.probs.add(RuleMalformedMIME, "part %s: %v", orRoot(path), err)
				break
			}
			n++
			err = w.entity(p.Header, p, depth+1, childPath(path, n), embedded, false, mediaType == "multipart/digest")
			if err != nil {
				return err
			}
		}
		if n == 0 {
			w.probs.add(RuleMalformedMIME, "part %s: %s has no parts", orRoot(path), mediaType)
		}
		return nil

	case mediaType == "message/rfc822" || mediaType == "message/global":
		if depth >= w.lim.MaxDepth {
			w.probs.add(RuleTooDeep, "part %s: message nested deeper than max_depth=%d", orRoot(path), w.lim.MaxDepth)
			return nil
		}
		dec, finish := w.transferDecoder(h, body, path)
		inner, br, err := readHeader(dec, w.lim.MaxHeaderBytes)
		if err != nil {
			w.probs.add(RuleMalformedMIME, "part %s: embedded message header: %v", orRoot(path), err)
		}
		// An embedded message is numbered like a top-level one below its
		// own section: its parts are path.1, path.2, ...
		err = w.entity(inner, br, depth+1, path, true, true, false)
		finish()
		return err
	}

	return w.leaf(h, body, depth, leafPath(path, root), mediaType, params, embedded)
}

func (w *walker) leaf(h textproto.Header, body io.Reader, depth int, path, mediaType string, params map[string]string, embedded bool) error {
	disp, dparams, _ := mime.ParseMediaType(h.Get("Content-Disposition"))
	dec, finish := w.transferDecoder(h, body, path)
	p := &part{
		Path:        path,
		Depth:       depth,
		Header:      h,
		MediaType:   mediaType,
		Params:      params,
		Disposition: strings.ToLower(disp),
		Filename:    filename(dparams, params),
		Embedded:    embedded,
		Body:        dec,
	}
	err := w.visit(p)
	finish()
	return err
}

// transferDecoder undoes the Content-Transfer-Encoding. Decoding errors do
// not reach the caller: they are recorded and the reader ends early, so
// plugins get whatever could be decoded. finish drains the rest of the body
// and records the problems seen.
func (w *walker) transferDecoder(h textproto.Header, body io.Reader, path string) (io.Reader, func()) {
	enc := strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding")))
	var (
		r      io.Reader = body
		filter *b64Filter
	)
	switch enc {
	case "base64":
		filter = &b64Filter{r: body}
		r = base64.NewDecoder(base64.RawStdEncoding, filter)
	case "quoted-printable":
		r = quotedprintable.NewReader(body)
	case "", "7bit", "8bit", "binary":
	default:
		w.probs.add(RuleMalformedMIME, "part %s: unknown transfer encoding %q, read as is", orRoot(path), clip(enc, 40))
	}
	er := &errReader{r: r}
	return er, func() {
		_, _ = io.Copy(io.Discard, er)
		if er.err != nil {
			w.probs.add(RuleMalformedMIME, "part %s: %s: %v", orRoot(path), orDefault(enc, "body"), er.err)
		}
		if filter != nil && filter.invalid > 0 {
			w.probs.add(RuleMalformedMIME, "part %s: %d bytes outside the base64 alphabet skipped", orRoot(path), filter.invalid)
		}
	}
}

// errReader turns the first read error into a clean end of data and keeps
// the error for the report.
type errReader struct {
	r   io.Reader
	err error
}

func (e *errReader) Read(p []byte) (int, error) {
	if e.err != nil {
		return 0, io.EOF
	}
	n, err := e.r.Read(p)
	if err != nil && err != io.EOF {
		e.err = err
		return n, io.EOF
	}
	return n, err
}

// b64Filter passes only base64 alphabet bytes. Mail in the wild has line
// noise, stray padding and odd line breaks inside base64 bodies; the
// standard decoder would stop at the first of them.
type b64Filter struct {
	r       io.Reader
	invalid int
}

func (f *b64Filter) Read(p []byte) (int, error) {
	for {
		n, err := f.r.Read(p)
		j := 0
		for _, c := range p[:n] {
			switch {
			case c >= 'A' && c <= 'Z', c >= 'a' && c <= 'z', c >= '0' && c <= '9', c == '+', c == '/':
				p[j] = c
				j++
			case c == '=', c == '\r', c == '\n', c == ' ', c == '\t':
			default:
				f.invalid++
			}
		}
		if j > 0 || err != nil {
			return j, err
		}
	}
}

// headerLimit is an io.LimitedReader that reports why it stopped.
type headerLimit struct {
	r io.Reader
	n int64
}

var errHeaderTooBig = errors.New("header larger than max_header_bytes")

func (l *headerLimit) Read(p []byte) (int, error) {
	if l.n <= 0 {
		return 0, errHeaderTooBig
	}
	if int64(len(p)) > l.n {
		p = p[:l.n]
	}
	n, err := l.r.Read(p)
	l.n -= int64(n)
	return n, err
}

func readHeader(r io.Reader, max int64) (textproto.Header, *bufio.Reader, error) {
	lr := &headerLimit{r: r, n: max}
	br := bufio.NewReader(lr)
	h, err := textproto.ReadHeader(br)
	lr.n = math.MaxInt64
	if err == io.EOF {
		// A message that is only a header, with no blank line after it.
		err = nil
	}
	return h, br, err
}

// splitHeader cuts raw at the first empty line.
func splitHeader(raw []byte) (head, body []byte) {
	i := bytes.Index(raw, []byte("\n\n"))
	j := bytes.Index(raw, []byte("\n\r\n"))
	switch {
	case i < 0 && j < 0:
		return raw, nil
	case j >= 0 && (i < 0 || j < i):
		return raw[:j+1], raw[j+3:]
	default:
		return raw[:i+1], raw[i+2:]
	}
}

// cleanHeader keeps the lines that look like header fields or their
// continuations and ends the block with an empty line.
func cleanHeader(head []byte) []byte {
	var out bytes.Buffer
	kept := false
	for _, line := range bytes.Split(head, []byte("\n")) {
		line = bytes.TrimRight(line, "\r")
		if len(line) == 0 {
			continue
		}
		if line[0] == ' ' || line[0] == '\t' {
			if kept {
				out.Write(line)
				out.WriteString("\r\n")
			}
			continue
		}
		kept = validFieldLine(line)
		if kept {
			out.Write(line)
			out.WriteString("\r\n")
		}
	}
	out.WriteString("\r\n")
	return out.Bytes()
}

func validFieldLine(line []byte) bool {
	i := bytes.IndexByte(line, ':')
	if i <= 0 {
		return false
	}
	for _, c := range bytes.TrimRight(line[:i], " \t") {
		if c < 33 || c > 126 {
			return false
		}
	}
	return true
}

func contentType(h textproto.Header, inDigest bool, probs *problems, path string) (string, map[string]string) {
	ct := h.Get("Content-Type")
	if strings.TrimSpace(ct) == "" {
		if inDigest {
			return "message/rfc822", map[string]string{}
		}
		return "text/plain", map[string]string{}
	}
	mt, params, err := mime.ParseMediaType(ct)
	if mt == "" {
		probs.add(RuleMalformedMIME, "part %s: bad Content-Type %q, read as text", orRoot(path), clip(ct, 60))
		return "text/plain", map[string]string{}
	}
	if err != nil {
		probs.add(RuleMalformedMIME, "part %s: bad Content-Type parameters: %v", orRoot(path), err)
	}
	if params == nil {
		params = map[string]string{}
	}
	return strings.ToLower(mt), params
}

var wordDecoder = &mime.WordDecoder{CharsetReader: charset.Reader}

func filename(dparams, ctparams map[string]string) string {
	name := dparams["filename"]
	if name == "" {
		name = ctparams["name"]
	}
	if name == "" {
		return ""
	}
	if dec, err := wordDecoder.DecodeHeader(name); err == nil {
		name = dec
	}
	return sanitize(name, 255)
}

// decodeHeaderText decodes RFC 2047 encoded words; on failure it returns the
// input unchanged.
func decodeHeaderText(s string) string {
	if dec, err := wordDecoder.DecodeHeader(s); err == nil {
		return dec
	}
	return s
}

// readText reads a text part as UTF-8: the declared charset first, for HTML
// a <meta> declaration, and Windows-1252 for undeclared 8-bit text, which is
// what such mail almost always is. It reads at most max bytes of source.
func readText(p *part, max int, probs *problems) (text string, truncated bool) {
	src, truncated := readAtMost(p.Body, max)
	cs := strings.ToLower(strings.TrimSpace(p.Params["charset"]))
	if cs == "" && p.MediaType == "text/html" {
		if _, name, certain := htmlcharset.DetermineEncoding(src, "text/html"); certain {
			cs = name
		}
	}
	if truncated && (cs == "" || cs == "utf-8" || cs == "utf8") {
		src = trimPartialRune(src)
	}
	var out []byte
	switch {
	case cs == "" || cs == "utf-8" || cs == "utf8" || cs == "us-ascii":
		out = src
		if !utf8.Valid(src) && cs == "" {
			out = decodeWith1252(src)
		}
	default:
		r, err := charset.Reader(cs, bytes.NewReader(src))
		if err != nil {
			probs.add(RuleMalformedMIME, "part %s: unknown charset %q, read as UTF-8", p.Path, clip(cs, 40))
			out = src
		} else if out, err = io.ReadAll(r); err != nil {
			probs.add(RuleMalformedMIME, "part %s: charset %q: %v", p.Path, clip(cs, 40), err)
		}
	}
	text = strings.ToValidUTF8(string(out), "\uFFFD")
	text = strings.ReplaceAll(text, "\r\n", "\n")
	if len(text) > max {
		// Conversion from a single-byte charset can make the text longer.
		text, truncated = clip(text, max), true
	}
	return text, truncated
}

// trimPartialRune drops an incomplete UTF-8 sequence where the source was
// cut, so that a valid text does not look invalid only because of the cut.
func trimPartialRune(b []byte) []byte {
	for i := 1; i <= utf8.UTFMax && i <= len(b); i++ {
		if utf8.RuneStart(b[len(b)-i]) {
			if !utf8.FullRune(b[len(b)-i:]) {
				return b[:len(b)-i]
			}
			break
		}
	}
	return b
}

func decodeWith1252(b []byte) []byte {
	out, err := charmap.Windows1252.NewDecoder().Bytes(b)
	if err != nil {
		return b
	}
	return out
}

// readAtMost reads up to max bytes and says whether there was more.
func readAtMost(r io.Reader, max int) ([]byte, bool) {
	b, _ := io.ReadAll(io.LimitReader(r, int64(max)+1))
	if len(b) > max {
		return b[:max], true
	}
	return b, false
}

func childPath(path string, n int) string {
	if path == "" {
		return strconv.Itoa(n)
	}
	return path + "." + strconv.Itoa(n)
}

// leafPath numbers the single body of a non-multipart message as section 1
// of that message, as IMAP does.
func leafPath(path string, root bool) string {
	if root {
		return childPath(path, 1)
	}
	return path
}

func orRoot(path string) string { return orDefault(path, "root") }

func orDefault(s, d string) string {
	if s == "" {
		return d
	}
	return s
}
