package extract

import (
	"bytes"
	"compress/zlib"
	"image"
	"image/color"
	"io"
	"regexp"
	"strconv"
	"strings"
)

// pdfInfo is what a static look at a PDF finds: link targets, the text of
// simple content streams, the presence of active features and embedded
// images (for QR codes). The file is never rendered or interpreted; the
// scanner looks for dictionary keys and string literals in the raw bytes and
// in the Flate-compressed streams, within fixed budgets.
type pdfInfo struct {
	URIs       []string
	Text       string
	JavaScript bool // /JS or /JavaScript
	Launch     bool // /Launch action
	OpenAction bool // /OpenAction or /AA (automatic actions)
	Embedded   bool // /EmbeddedFile
	Encrypted  bool // /Encrypt: strings are encrypted, links not readable
	Images     []image.Image
	JPEGs      [][]byte
}

const (
	pdfMaxStreams      = 500
	pdfMaxInflate      = 4 << 20  // one stream
	pdfMaxInflateTotal = 16 << 20 // all streams of one file
	pdfMaxURIs         = 50
	pdfMaxText         = 64 << 10
	pdfMaxImages       = 10
)

var (
	pdfStream = regexp.MustCompile(`stream\r?\n`)
	pdfWidth  = regexp.MustCompile(`/Width\s+(\d{1,6})`)
	pdfHeight = regexp.MustCompile(`/Height\s+(\d{1,6})`)
	pdfBPC    = regexp.MustCompile(`/BitsPerComponent\s+(\d{1,2})`)
)

// scanPDF inspects data, which may be cut short.
func scanPDF(data []byte, maxImageBytes int64, maxPixels int) pdfInfo {
	var info pdfInfo
	var text strings.Builder
	chunks := [][]byte{data}
	inflated := 0
	streams := 0
	for off := 0; streams < pdfMaxStreams; {
		loc := pdfStream.FindIndex(data[off:])
		if loc == nil {
			break
		}
		start := off + loc[1]
		kw := off + loc[0]
		off = start
		// "endstream" also matches the regexp's "stream"; only a keyword
		// that follows a dictionary starts a stream.
		if kw >= 3 && string(data[kw-3:kw]) == "end" {
			continue
		}
		dictStart := bytes.LastIndex(data[max(0, kw-4096):kw], []byte("obj"))
		if dictStart < 0 {
			continue
		}
		dict := data[max(0, kw-4096)+dictStart : kw]
		end := bytes.Index(data[start:], []byte("endstream"))
		if end < 0 {
			end = len(data) - start
		}
		raw := data[start : start+end]
		off = start + end
		streams++
		isImage := bytes.Contains(dict, []byte("/Image"))
		switch {
		case isImage && bytes.Contains(dict, []byte("/DCTDecode")):
			if len(info.JPEGs)+len(info.Images) < pdfMaxImages && int64(len(raw)) <= maxImageBytes {
				info.JPEGs = append(info.JPEGs, raw)
			}
		case bytes.Contains(dict, []byte("/FlateDecode")):
			if inflated >= pdfMaxInflateTotal {
				continue
			}
			out := inflate(raw, min(pdfMaxInflate, pdfMaxInflateTotal-inflated))
			inflated += len(out)
			if isImage {
				if img := rawImage(dict, out, maxPixels); img != nil && len(info.JPEGs)+len(info.Images) < pdfMaxImages {
					info.Images = append(info.Images, img)
				}
				continue
			}
			chunks = append(chunks, out)
		default:
			if !isImage {
				chunks = append(chunks, raw)
			}
		}
	}
	for i, c := range chunks {
		info.names(c)
		if len(info.URIs) < pdfMaxURIs {
			info.uris(c)
		}
		if i > 0 && text.Len() < pdfMaxText {
			pdfText(c, &text)
		}
	}
	info.Text = clip(strings.TrimSpace(text.String()), pdfMaxText)
	return info
}

func inflate(raw []byte, limit int) []byte {
	zr, err := zlib.NewReader(bytes.NewReader(raw))
	if err != nil {
		return nil
	}
	defer zr.Close()
	out, _ := io.ReadAll(io.LimitReader(zr, int64(limit)))
	return out
}

// rawImage turns an uncompressed 8-bit grey or RGB image into an image,
// when its size is plausible.
func rawImage(dict, data []byte, maxPixels int) image.Image {
	num := func(re *regexp.Regexp) int {
		m := re.FindSubmatch(dict)
		if m == nil {
			return 0
		}
		n, _ := strconv.Atoi(string(m[1]))
		return n
	}
	w, h, bpc := num(pdfWidth), num(pdfHeight), num(pdfBPC)
	if w <= 0 || h <= 0 || bpc != 8 || w*h > maxPixels {
		return nil
	}
	switch {
	case bytes.Contains(dict, []byte("/DeviceGray")) && len(data) >= w*h:
		return &image.Gray{Pix: data[:w*h], Stride: w, Rect: image.Rect(0, 0, w, h)}
	case bytes.Contains(dict, []byte("/DeviceRGB")) && len(data) >= w*h*3:
		img := image.NewGray(image.Rect(0, 0, w, h))
		for i := range w * h {
			r, g, b := data[3*i], data[3*i+1], data[3*i+2]
			img.Pix[i] = color.GrayModel.Convert(color.RGBA{r, g, b, 255}).(color.Gray).Y
		}
		return img
	}
	return nil
}

// names records the keys that mark active or hidden content. Names may be
// written with #xx escapes (/J#61vaScript), which are undone.
func (info *pdfInfo) names(b []byte) {
	for i := 0; i < len(b); i++ {
		if b[i] != '/' {
			continue
		}
		j := i + 1
		var name []byte
		for j < len(b) && j-i < 40 && !pdfDelim(b[j]) {
			if b[j] == '#' && j+2 < len(b) {
				if v, err := strconv.ParseUint(string(b[j+1:j+3]), 16, 8); err == nil {
					name = append(name, byte(v))
					j += 3
					continue
				}
			}
			name = append(name, b[j])
			j++
		}
		switch string(name) {
		case "JS", "JavaScript":
			info.JavaScript = true
		case "Launch":
			info.Launch = true
		case "OpenAction", "AA":
			info.OpenAction = true
		case "EmbeddedFile":
			info.Embedded = true
		case "Encrypt":
			info.Encrypted = true
		case "URI":
			// read by uris
		}
		i = j - 1
	}
}

func pdfDelim(c byte) bool {
	switch c {
	case ' ', '\t', '\r', '\n', '\f', 0, '/', '(', ')', '<', '>', '[', ']', '{', '}', '%':
		return true
	}
	return false
}

// uris reads the string after each /URI key.
func (info *pdfInfo) uris(b []byte) {
	for off := 0; len(info.URIs) < pdfMaxURIs; {
		i := bytes.Index(b[off:], []byte("/URI"))
		if i < 0 {
			return
		}
		p := off + i + 4
		off = p
		if p < len(b) && !pdfDelim(b[p]) {
			continue // /URIs, /URIAction, ...
		}
		for p < len(b) && (b[p] == ' ' || b[p] == '\r' || b[p] == '\n' || b[p] == '\t') {
			p++
		}
		if p >= len(b) {
			return
		}
		var s string
		var n int
		switch b[p] {
		case '(':
			s, n = pdfLiteral(b[p:])
		case '<':
			s, n = pdfHex(b[p:])
		default:
			continue
		}
		off = p + n
		s = strings.TrimSpace(s)
		if s != "" {
			info.URIs = append(info.URIs, clip(s, maxURLLen))
		}
	}
}

// pdfLiteral decodes a (string) literal with escapes and balanced
// parentheses; n is the number of bytes consumed.
func pdfLiteral(b []byte) (string, int) {
	var out []byte
	depth := 0
	for i := 0; i < len(b) && len(out) < maxURLLen*2; i++ {
		c := b[i]
		switch {
		case c == '\\' && i+1 < len(b):
			i++
			switch e := b[i]; e {
			case 'n':
				out = append(out, '\n')
			case 'r':
				out = append(out, '\r')
			case 't':
				out = append(out, '\t')
			case '\r', '\n':
			default:
				if e >= '0' && e <= '7' {
					v := 0
					k := 0
					for ; k < 3 && i+k < len(b) && b[i+k] >= '0' && b[i+k] <= '7'; k++ {
						v = v*8 + int(b[i+k]-'0')
					}
					out = append(out, byte(v))
					i += k - 1
				} else {
					out = append(out, e)
				}
			}
		case c == '(':
			depth++
			if depth > 1 {
				out = append(out, c)
			}
		case c == ')':
			depth--
			if depth == 0 {
				return string(out), i + 1
			}
			out = append(out, c)
		default:
			if depth > 0 {
				out = append(out, c)
			}
		}
	}
	return string(out), len(b)
}

func pdfHex(b []byte) (string, int) {
	end := bytes.IndexByte(b, '>')
	if end < 0 || end > maxURLLen*2 {
		return "", 1
	}
	var out []byte
	var hi int = -1
	for _, c := range b[1:end] {
		v, err := strconv.ParseUint(string(c), 16, 8)
		if err != nil {
			continue
		}
		if hi < 0 {
			hi = int(v)
		} else {
			out = append(out, byte(hi<<4|int(v)))
			hi = -1
		}
	}
	if hi >= 0 {
		out = append(out, byte(hi<<4))
	}
	return string(out), end + 1
}

var pdfShowText = regexp.MustCompile(`\)\s*(?:Tj|'|")|\]\s*TJ`)

// pdfText collects the string literals shown by Tj, ', " and TJ in a
// content stream. It only gives readable text for simple fonts with a
// standard encoding; text in CID fonts comes out as noise and is dropped
// by the printable check.
func pdfText(b []byte, out *strings.Builder) {
	if !pdfShowText.Match(b) {
		return
	}
	for i := 0; i < len(b) && out.Len() < pdfMaxText; i++ {
		if b[i] != '(' {
			continue
		}
		s, n := pdfLiteral(b[i:])
		rest := bytes.TrimLeft(b[i+n:min(len(b), i+n+64)], " \r\n\t")
		show := bytes.HasPrefix(rest, []byte("Tj")) || bytes.HasPrefix(rest, []byte("'")) || bytes.HasPrefix(rest, []byte("\""))
		if !show {
			// Inside a TJ array: the array ends with "] TJ".
			if j := bytes.IndexByte(rest, ']'); j >= 0 && bytes.HasPrefix(bytes.TrimLeft(rest[j+1:], " \r\n\t"), []byte("TJ")) {
				show = true
			}
		}
		if show && printable(s) {
			out.WriteString(s)
			if bytes.HasPrefix(rest, []byte("Tj")) || bytes.HasPrefix(rest, []byte("'")) {
				out.WriteByte('\n')
			}
		}
		i += n - 1
	}
}

func printable(s string) bool {
	if s == "" {
		return false
	}
	ok := 0
	for i := 0; i < len(s); i++ {
		if c := s[i]; c >= 0x20 && c < 0x7f || c == '\n' || c == '\t' {
			ok++
		}
	}
	return ok*10 >= len(s)*9
}
