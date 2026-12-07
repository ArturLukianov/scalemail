// Package reports parses DMARC aggregate reports (RFC 7489 appendix C) and
// SMTP TLS reports (RFC 8460) out of report mail.
//
// The input is mail from the Internet: anyone can send it, and it may be
// built to exhaust memory or time. Every stage is bounded: the size of an
// encoded part, of the decoded attachment and of the decompressed report,
// the entries of a zip archive (only the first report file is read, the
// central directory may list at most a few), the records and string
// lengths. Archives are read in memory, never written to disk. The XML
// decoder is strict, refuses a document type declaration and expands no
// entities beyond the five predefined ones.
package reports

import (
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"path"
	"strings"
)

// Limits bound the work for one message.
type Limits struct {
	MaxPartBytes   int64 // an attachment after transfer decoding (compressed)
	MaxReportBytes int64 // the report after decompression
	MaxRecords     int   // DMARC records, TLS failure details
	MaxZipEntries  int   // entries the central directory may list
	MaxParts       int   // MIME parts looked at
	MaxDepth       int   // multipart nesting
}

// DefaultLimits are used for zero fields.
var DefaultLimits = Limits{
	MaxPartBytes:   5 << 20,
	MaxReportBytes: 10 << 20,
	MaxRecords:     20000,
	MaxZipEntries:  16,
	MaxParts:       32,
	MaxDepth:       4,
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits
	if l.MaxPartBytes > 0 {
		d.MaxPartBytes = l.MaxPartBytes
	}
	if l.MaxReportBytes > 0 {
		d.MaxReportBytes = l.MaxReportBytes
	}
	if l.MaxRecords > 0 {
		d.MaxRecords = l.MaxRecords
	}
	if l.MaxZipEntries > 0 {
		d.MaxZipEntries = l.MaxZipEntries
	}
	if l.MaxParts > 0 {
		d.MaxParts = l.MaxParts
	}
	if l.MaxDepth > 0 {
		d.MaxDepth = l.MaxDepth
	}
	return d
}

// Errors that say why a report was refused.
var (
	ErrNoReport     = errors.New("no report attachment found")
	ErrTooLarge     = errors.New("report larger than the limit after decompression")
	ErrPartTooLarge = errors.New("attachment larger than the limit")
	ErrZip          = errors.New("unusable zip archive")
	ErrMalformed    = errors.New("malformed report")
)

// Found is what one message carried: at most one report.
type Found struct {
	DMARC *DMARC
	TLS   *TLS
}

type kind int

const (
	kindNone kind = iota
	kindDMARC
	kindTLS
)

// candidate is an attachment that may hold a report.
type candidate struct {
	kind     kind
	ctype    string
	filename string
	data     []byte // after transfer decoding, still compressed
}

// Extract finds the first report in a raw message and parses it.
func Extract(raw []byte, lim Limits) (Found, error) {
	lim = lim.withDefaults()
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return Found{}, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	var cands []candidate
	parts := 0
	var firstErr error
	var walk func(h textHeader, body io.Reader, depth int)
	walk = func(h textHeader, body io.Reader, depth int) {
		if parts >= lim.MaxParts || len(cands) > 0 {
			return
		}
		parts++
		ct, params, err := mime.ParseMediaType(h.Get("Content-Type"))
		if err != nil {
			ct = "text/plain"
		}
		ct = strings.ToLower(ct)
		if strings.HasPrefix(ct, "multipart/") {
			if depth >= lim.MaxDepth || params["boundary"] == "" {
				return
			}
			mr := multipart.NewReader(body, params["boundary"])
			for {
				p, err := mr.NextRawPart()
				if err != nil {
					return
				}
				walk(textHeader(p.Header), p, depth+1)
				if parts >= lim.MaxParts || len(cands) > 0 {
					return
				}
			}
		}
		name := filename(h, params)
		k := classify(ct, name)
		if k == kindNone {
			return
		}
		data, err := decodeTransfer(h.Get("Content-Transfer-Encoding"), body, lim.MaxPartBytes)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			return
		}
		cands = append(cands, candidate{kind: k, ctype: ct, filename: name, data: data})
	}
	walk(textHeader(msg.Header), msg.Body, 0)
	if len(cands) == 0 {
		if firstErr != nil {
			return Found{}, firstErr
		}
		return Found{}, ErrNoReport
	}
	c := cands[0]
	doc, err := decompress(c, lim)
	if err != nil {
		return Found{}, err
	}
	if c.kind == kindTLS || looksJSON(doc) {
		t, err := ParseTLS(doc, lim)
		if err != nil {
			return Found{}, err
		}
		return Found{TLS: t}, nil
	}
	d, err := ParseDMARC(bytes.NewReader(doc), lim)
	if err != nil {
		return Found{}, err
	}
	return Found{DMARC: d}, nil
}

type textHeader map[string][]string

func (h textHeader) Get(k string) string {
	return mail.Header(h).Get(k)
}

func filename(h textHeader, ctParams map[string]string) string {
	name := ctParams["name"]
	if _, dp, err := mime.ParseMediaType(h.Get("Content-Disposition")); err == nil && dp["filename"] != "" {
		name = dp["filename"]
	}
	if dec, err := new(mime.WordDecoder).DecodeHeader(name); err == nil {
		name = dec
	}
	if len(name) > 255 {
		name = name[:255]
	}
	return strings.ToLower(path.Base(strings.ReplaceAll(name, "\\", "/")))
}

func classify(ct, name string) kind {
	switch ct {
	case "application/tlsrpt+json", "application/tlsrpt+gzip":
		return kindTLS
	}
	switch {
	case strings.HasSuffix(name, ".json"), strings.HasSuffix(name, ".json.gz"):
		return kindTLS
	case strings.HasSuffix(name, ".xml"), strings.HasSuffix(name, ".xml.gz"), strings.HasSuffix(name, ".zip"),
		strings.HasSuffix(name, ".gz"):
		return kindDMARC
	}
	switch ct {
	case "application/gzip", "application/x-gzip", "application/zip", "application/x-zip-compressed",
		"application/xml", "text/xml":
		return kindDMARC
	}
	return kindNone
}

func decodeTransfer(cte string, body io.Reader, max int64) ([]byte, error) {
	var r io.Reader
	switch strings.ToLower(strings.TrimSpace(cte)) {
	case "base64":
		r = base64.NewDecoder(base64.StdEncoding, &newlineSkipper{r: bufio.NewReader(body)})
	case "quoted-printable":
		r = quotedprintable.NewReader(body)
	default:
		r = body
	}
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if int64(len(data)) > max {
		return nil, ErrPartTooLarge
	}
	return data, nil
}

// newlineSkipper drops CR, LF and spaces so that base64.NewDecoder sees a
// clean stream.
type newlineSkipper struct{ r *bufio.Reader }

func (n *newlineSkipper) Read(p []byte) (int, error) {
	i := 0
	for i < len(p) {
		c, err := n.r.ReadByte()
		if err != nil {
			if i > 0 {
				return i, nil
			}
			return 0, err
		}
		if c == '\r' || c == '\n' || c == ' ' || c == '\t' {
			continue
		}
		p[i] = c
		i++
	}
	return i, nil
}

func isGzip(b []byte) bool { return len(b) >= 2 && b[0] == 0x1f && b[1] == 0x8b }
func isZip(b []byte) bool  { return len(b) >= 4 && string(b[:4]) == "PK\x03\x04" }

func looksJSON(b []byte) bool {
	b = bytes.TrimLeft(b, " \t\r\n\xef\xbb\xbf")
	return len(b) > 0 && b[0] == '{'
}

// readCapped reads r up to max bytes and fails beyond.
func readCapped(r io.Reader, max int64) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	if int64(len(data)) > max {
		return nil, ErrTooLarge
	}
	return data, nil
}

func decompress(c candidate, lim Limits) ([]byte, error) {
	switch {
	case isGzip(c.data):
		zr, err := gzip.NewReader(bytes.NewReader(c.data))
		if err != nil {
			return nil, fmt.Errorf("%w: gzip: %v", ErrMalformed, err)
		}
		// One member only: a concatenated second member would be a way to
		// smuggle a second document past the first one's checks.
		zr.Multistream(false)
		defer zr.Close()
		return readCapped(zr, lim.MaxReportBytes)
	case isZip(c.data):
		return unzip(c.data, lim)
	}
	if int64(len(c.data)) > lim.MaxReportBytes {
		return nil, ErrTooLarge
	}
	return c.data, nil
}

// zipEntries reads the entry count from the end of central directory
// record before archive/zip parses the directory, so that a directory
// listing millions of entries is refused without being read.
func zipEntries(b []byte) (int, error) {
	const eocdLen = 22
	start := max(len(b)-(eocdLen+65535), 0)
	i := bytes.LastIndex(b[start:], []byte("PK\x05\x06"))
	if i < 0 || start+i+eocdLen > len(b) {
		return 0, fmt.Errorf("%w: no end of central directory", ErrZip)
	}
	rec := b[start+i:]
	total := binary.LittleEndian.Uint16(rec[10:12])
	if total == 0xFFFF || binary.LittleEndian.Uint32(rec[16:20]) == 0xFFFFFFFF {
		return 0, fmt.Errorf("%w: zip64 archives are not accepted", ErrZip)
	}
	return int(total), nil
}

func unzip(b []byte, lim Limits) ([]byte, error) {
	n, err := zipEntries(b)
	if err != nil {
		return nil, err
	}
	if n > lim.MaxZipEntries {
		return nil, fmt.Errorf("%w: %d entries, at most %d", ErrZip, n, lim.MaxZipEntries)
	}
	zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b)))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrZip, err)
	}
	if len(zr.File) > lim.MaxZipEntries {
		return nil, fmt.Errorf("%w: too many entries", ErrZip)
	}
	for _, f := range zr.File {
		name := strings.ToLower(f.Name)
		if f.FileInfo().IsDir() || !(strings.HasSuffix(name, ".xml") || strings.HasSuffix(name, ".json")) {
			continue
		}
		// The size in the header is the sender's claim; the limit below is
		// what actually holds.
		if f.UncompressedSize64 > uint64(lim.MaxReportBytes) {
			return nil, ErrTooLarge
		}
		rc, err := f.Open()
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrZip, err)
		}
		defer rc.Close()
		return readCapped(rc, lim.MaxReportBytes)
	}
	return nil, fmt.Errorf("%w: no .xml or .json entry", ErrZip)
}
