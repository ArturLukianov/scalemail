// Package attacks holds the modern-attack test set of the lab: inert
// messages that use the delivery patterns of current e-mail attacks
// (ClickFix, HTML smuggling, callback phishing, ...) and legitimate
// look-alikes, so that what the gateway catches and what it wrongly flags can
// be measured. Samples are defined in Go (samples.go), written to
// lab/attacks/samples by `go run ./lab/attacks/gen`, sent through the lab by
// lab/attacks/run.sh and run offline through the static stages by the tests
// of this package.
//
// Everything here is inert: commands are echo placeholders, hosts are under
// .test or .example (or real vendor domains with made-up paths, where the
// technique is the abuse of such a domain), smuggled "payloads" are a line of
// text, phone numbers are in the fictional 555-01xx range.
package attacks

import (
	"archive/zip"
	"bytes"
	"compress/zlib"
	"encoding/base64"
	"fmt"
	"image"
	"image/color"
	"image/draw"
	"image/jpeg"
	"image/png"
	"strings"

	"github.com/makiuchi-d/gozxing"
	"github.com/makiuchi-d/gozxing/qrcode"
	"golang.org/x/image/font"
	"golang.org/x/image/font/basicfont"
	"golang.org/x/image/math/fixed"
)

// Marker is in every placeholder command and payload, so that a sample
// that ends up somewhere it should not is easy to recognise.
const Marker = "SCALEMAIL-LAB-TEST-ONLY"

// date is fixed so that the generated files do not change between runs.
const date = "Mon, 07 Dec 2026 09:00:00 +0000"

// builder numbers MIME boundaries per message, deterministically.
type builder struct{ n int }

func (b *builder) boundary() string {
	b.n++
	return fmt.Sprintf("=_mg_%d", b.n)
}

// message assembles a full message: header fields, then one MIME entity
// (the output of text, html, multipart, ...).
func message(from, to, subject string, extra []string, entity string) []byte {
	var s strings.Builder
	fmt.Fprintf(&s, "From: %s\nTo: %s\nSubject: %s\nDate: %s\n", from, to, subject, date)
	dom := from
	if i := strings.LastIndexByte(dom, '@'); i >= 0 {
		dom = strings.Trim(dom[i+1:], "> ")
	}
	id := strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' {
			return r
		}
		return '-'
	}, strings.ToLower(subject))
	fmt.Fprintf(&s, "Message-ID: <%s@%s>\n", clipStr(id, 40), dom)
	for _, h := range extra {
		s.WriteString(h + "\n")
	}
	s.WriteString("MIME-Version: 1.0\n")
	s.WriteString(entity)
	return []byte(s.String())
}

func clipStr(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func text(body string) string {
	return "Content-Type: text/plain; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n" + body + "\n"
}

func html(body string) string {
	return "Content-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: 8bit\n\n" + body + "\n"
}

// multipart wraps entities in a multipart/<kind>.
func (b *builder) multipart(kind string, parts ...string) string {
	bd := b.boundary()
	var s strings.Builder
	fmt.Fprintf(&s, "Content-Type: multipart/%s; boundary=\"%s\"\n\n", kind, bd)
	for _, p := range parts {
		fmt.Fprintf(&s, "--%s\n%s", bd, p)
		if !strings.HasSuffix(p, "\n") {
			s.WriteString("\n")
		}
	}
	fmt.Fprintf(&s, "--%s--\n", bd)
	return s.String()
}

// attach is a base64 attachment.
func attach(name, ctype string, data []byte) string {
	return fmt.Sprintf("Content-Type: %s; name=\"%s\"\nContent-Disposition: attachment; filename=\"%s\"\nContent-Transfer-Encoding: base64\n\n%s\n",
		ctype, name, name, wrap76(base64.StdEncoding.EncodeToString(data)))
}

// inline is an inline image referenced by cid.
func inline(cid, ctype string, data []byte) string {
	return fmt.Sprintf("Content-Type: %s\nContent-ID: <%s>\nContent-Disposition: inline\nContent-Transfer-Encoding: base64\n\n%s\n",
		ctype, cid, wrap76(base64.StdEncoding.EncodeToString(data)))
}

// calendar is a text/calendar part as invitations send it.
func calendar(ics string) string {
	return "Content-Type: text/calendar; charset=utf-8; method=REQUEST\nContent-Transfer-Encoding: 8bit\n\n" + ics
}

func wrap76(s string) string {
	var b strings.Builder
	for len(s) > 76 {
		b.WriteString(s[:76] + "\n")
		s = s[76:]
	}
	b.WriteString(s)
	return b.String()
}

// zipOf builds a ZIP archive of name/content pairs, in order.
func zipOf(files ...string) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i := 0; i+1 < len(files); i += 2 {
		f, err := w.CreateHeader(&zip.FileHeader{Name: files[i], Method: zip.Deflate})
		if err != nil {
			panic(err)
		}
		f.Write([]byte(files[i+1]))
	}
	if err := w.Close(); err != nil {
		panic(err)
	}
	return buf.Bytes()
}

// encryptedZip is a ZIP whose entries carry the "encrypted" flag. The data
// is not actually encrypted (it is stored text): a filter sees the same
// headers as for a password-protected archive, which is what matters here.
func encryptedZip(files ...string) []byte {
	var buf bytes.Buffer
	w := zip.NewWriter(&buf)
	for i := 0; i+1 < len(files); i += 2 {
		f, err := w.CreateHeader(&zip.FileHeader{Name: files[i], Method: zip.Store})
		if err != nil {
			panic(err)
		}
		f.Write([]byte(files[i+1]))
	}
	w.Close()
	b := buf.Bytes()
	for _, sig := range [][]byte{[]byte("PK\x03\x04"), []byte("PK\x01\x02")} {
		off := 6 // general purpose flags in a local header
		if sig[2] == 1 {
			off = 8 // in a central directory header
		}
		for i := 0; ; {
			j := bytes.Index(b[i:], sig)
			if j < 0 {
				break
			}
			b[i+j+off] |= 1
			i += j + 4
		}
	}
	return b
}

// textPNG renders lines of text as a PNG, black on light grey, with the
// basic 7x13 font: the "instructions in a picture" of image-only lures.
func textPNG(lines ...string) []byte {
	w, h := 0, 20+len(lines)*18
	for _, l := range lines {
		w = max(w, 20+len(l)*7)
	}
	img := image.NewRGBA(image.Rect(0, 0, w, h))
	draw.Draw(img, img.Bounds(), &image.Uniform{color.RGBA{0xee, 0xee, 0xee, 0xff}}, image.Point{}, draw.Src)
	d := &font.Drawer{Dst: img, Src: image.Black, Face: basicfont.Face7x13}
	for i, l := range lines {
		d.Dot = fixed.P(10, 24+i*18)
		d.DrawString(l)
	}
	var buf bytes.Buffer
	png.Encode(&buf, img)
	return buf.Bytes()
}

// qrGray renders text as a QR code, a grey image with a quiet zone.
func qrGray(text string) *image.Gray {
	bm, err := qrcode.NewQRCodeWriter().Encode(text, gozxing.BarcodeFormat_QR_CODE, 200, 200, nil)
	if err != nil {
		panic(err)
	}
	img := image.NewGray(image.Rect(0, 0, bm.GetWidth(), bm.GetHeight()))
	for y := range bm.GetHeight() {
		for x := range bm.GetWidth() {
			if bm.Get(x, y) {
				img.SetGray(x, y, color.Gray{0})
			} else {
				img.SetGray(x, y, color.Gray{255})
			}
		}
	}
	return img
}

// pdfDoc is a minimal hand-written PDF: one page with text lines, optional
// link annotations and an optional QR image. With objStm the annotations
// sit in a compressed object stream, as PDF 1.5 writers produce them.
type pdfDoc struct {
	lines  []string
	links  []string
	qrJPEG []byte // DCTDecode image drawn on the page
	sig    bool   // a signature field with a (dummy) signature dictionary
	objStm bool
}

func (d pdfDoc) bytes() []byte {
	type obj struct {
		num  int
		body string
	}
	var objs []obj
	var stmObjs []obj
	add := func(body string) int {
		n := len(objs) + len(stmObjs) + 1
		objs = append(objs, obj{n, body})
		return n
	}
	// Numbers are fixed up front so references can be written directly.
	catalog, pages, page, font := 1, 2, 3, 4
	objs = append(objs, obj{catalog, ""}, obj{pages, ""}, obj{page, ""}, obj{font, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"})

	var content strings.Builder
	content.WriteString("BT /F1 12 Tf 50 780 Td 16 TL\n")
	for _, l := range d.lines {
		content.WriteString("(" + pdfEscape(l) + ") Tj T*\n")
	}
	content.WriteString("ET\n")
	resources := "/Font << /F1 4 0 R >>"
	var imgNum int
	if d.qrJPEG != nil {
		imgNum = add("") // filled below, needs the stream
		content.WriteString("q 200 0 0 200 50 400 cm /Im1 Do Q\n")
		resources += fmt.Sprintf(" /XObject << /Im1 %d 0 R >>", imgNum)
	}
	cs := content.String()
	contentNum := add(fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(cs), cs))

	var annots []int
	next := len(objs) + 1
	for _, l := range d.links {
		body := fmt.Sprintf("<< /Type /Annot /Subtype /Link /Rect [50 700 300 720] /Border [0 0 0] /A << /S /URI /URI (%s) >> >>", pdfEscape(l))
		if d.objStm {
			stmObjs = append(stmObjs, obj{next, body})
		} else {
			objs = append(objs, obj{next, body})
		}
		annots = append(annots, next)
		next++
	}
	acro := ""
	if d.sig {
		sigNum := add("<< /Type /Sig /Filter /Adobe.PPKLite /SubFilter /adbe.pkcs7.detached /Name (Partner Billing) /M (D:20261207090000Z) /ByteRange [0 0 0 0] /Contents <" + strings.Repeat("00", 64) + "> >>")
		fieldNum := add(fmt.Sprintf("<< /Type /Annot /Subtype /Widget /FT /Sig /T (Signature1) /Rect [0 0 0 0] /V %d 0 R /P 3 0 R >>", sigNum))
		annots = append(annots, fieldNum)
		acro = fmt.Sprintf(" /AcroForm << /Fields [%d 0 R] /SigFlags 3 >>", fieldNum)
	}
	refs := make([]string, len(annots))
	for i, a := range annots {
		refs[i] = fmt.Sprintf("%d 0 R", a)
	}
	objs[0].body = "<< /Type /Catalog /Pages 2 0 R" + acro + " >>"
	objs[1].body = "<< /Type /Pages /Kids [3 0 R] /Count 1 >>"
	pg := fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << %s >> /Contents %d 0 R", resources, contentNum)
	if len(refs) > 0 {
		pg += " /Annots [" + strings.Join(refs, " ") + "]"
	}
	objs[2].body = pg + " >>"
	if imgNum > 0 {
		cfg, _ := jpeg.DecodeConfig(bytes.NewReader(d.qrJPEG))
		for i := range objs {
			if objs[i].num == imgNum {
				objs[i].body = fmt.Sprintf("<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /DCTDecode /Length %d >>\nstream\n%s\nendstream",
					cfg.Width, cfg.Height, len(d.qrJPEG), d.qrJPEG)
			}
		}
	}
	if len(stmObjs) > 0 {
		var hdr, data strings.Builder
		for _, o := range stmObjs {
			fmt.Fprintf(&hdr, "%d %d ", o.num, data.Len())
			data.WriteString(o.body + "\n")
		}
		raw := hdr.String() + data.String()
		var z bytes.Buffer
		zw := zlib.NewWriter(&z)
		zw.Write([]byte(raw))
		zw.Close()
		objs = append(objs, obj{next, fmt.Sprintf("<< /Type /ObjStm /N %d /First %d /Filter /FlateDecode /Length %d >>\nstream\n%s\nendstream",
			len(stmObjs), hdr.Len(), z.Len(), z.String())})
	}

	var out bytes.Buffer
	out.WriteString("%PDF-1.7\n%\xe2\xe3\xcf\xd3\n")
	offsets := map[int]int{}
	maxNum := 0
	for _, o := range objs {
		offsets[o.num] = out.Len()
		fmt.Fprintf(&out, "%d 0 obj\n%s\nendobj\n", o.num, o.body)
		maxNum = max(maxNum, o.num)
	}
	for _, o := range stmObjs {
		maxNum = max(maxNum, o.num)
	}
	xref := out.Len()
	fmt.Fprintf(&out, "xref\n0 %d\n0000000000 65535 f \n", maxNum+1)
	for n := 1; n <= maxNum; n++ {
		if off, ok := offsets[n]; ok {
			fmt.Fprintf(&out, "%010d 00000 n \n", off)
		} else {
			// In the object stream; a classic xref cannot say where, and
			// readers that care rebuild it. Good enough for a filter test.
			out.WriteString("0000000000 00000 f \n")
		}
	}
	fmt.Fprintf(&out, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", maxNum+1, xref)
	return out.Bytes()
}

func pdfEscape(s string) string {
	return strings.NewReplacer(`\`, `\\`, `(`, `\(`, `)`, `\)`).Replace(s)
}

// jpegOf encodes an image as a high-quality JPEG.
func jpegOf(img image.Image) []byte {
	var buf bytes.Buffer
	jpeg.Encode(&buf, img, &jpeg.Options{Quality: 95})
	return buf.Bytes()
}
