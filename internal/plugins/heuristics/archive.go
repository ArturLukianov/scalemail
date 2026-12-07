package heuristics

import (
	"archive/zip"
	"bytes"
	"encoding/binary"
	"io"

	gomessage "github.com/emersion/go-message"

	"scalemail/internal/core"
)

// The extractors keep only the detected type of an attachment, not its
// bytes, and whether an archive is encrypted is in its headers. So this
// rule reads the message again, but only when an attachment already looks
// like a ZIP or RAR archive, and only up to archiveMax bytes of a part. An
// `encrypted` attribute from extract-mime would make this unnecessary.
const (
	archiveMax      = 16 << 20 // ZIP: the central directory is at the end
	archiveMaxParts = 200
	archiveMaxDepth = 10
)

var archiveTypes = map[string]bool{
	"application/zip": true, "application/x-rar-compressed": true, "application/vnd.rar": true,
}

func (p *Plugin) attachmentEncryptedArchive(v *view) hit {
	var h hit
	byName := map[string]string{}
	for _, a := range v.of(core.ArtifactAttachment) {
		last, _ := extensions(a.Value)
		if archiveTypes[a.Attrs["detected_type"]] || last == "zip" || last == "rar" {
			byName[a.Value] = a.ID
		}
	}
	if len(byName) == 0 {
		return h
	}
	w := &archiveWalker{v: v}
	w.read(v.m.Raw)
	for _, f := range w.found {
		id, ok := byName[f.name]
		if !ok {
			// The extractor names unnamed parts by their position; the
			// finding still counts without an artifact ID.
			id = ""
		}
		h.add(f.name+" ("+f.kind+")", id)
	}
	return h
}

type encryptedPart struct{ name, kind string }

type archiveWalker struct {
	v     *view
	parts int
	found []encryptedPart
}

func (w *archiveWalker) read(raw []byte) {
	e, err := gomessage.Read(bytes.NewReader(raw))
	if e == nil || err != nil && !gomessage.IsUnknownCharset(err) && !gomessage.IsUnknownEncoding(err) {
		return
	}
	w.entity(e, 0)
}

func (w *archiveWalker) entity(e *gomessage.Entity, depth int) {
	if depth > archiveMaxDepth || w.parts >= archiveMaxParts || w.v.ctx.Err() != nil {
		if err := w.v.ctx.Err(); err != nil {
			w.v.err = err
		}
		return
	}
	w.parts++
	if mr := e.MultipartReader(); mr != nil {
		for {
			part, err := mr.NextPart()
			if err != nil {
				if part == nil {
					return
				}
				if !gomessage.IsUnknownCharset(err) && !gomessage.IsUnknownEncoding(err) {
					return
				}
			}
			w.entity(part, depth+1)
			if w.parts >= archiveMaxParts {
				return
			}
		}
	}
	mt, _, _ := e.Header.ContentType()
	if mt == "message/rfc822" {
		inner, err := gomessage.Read(io.LimitReader(e.Body, 32<<20))
		if inner != nil && (err == nil || gomessage.IsUnknownCharset(err) || gomessage.IsUnknownEncoding(err)) {
			w.entity(inner, depth+1)
		}
		return
	}
	data, _ := io.ReadAll(io.LimitReader(e.Body, archiveMax))
	kind := encryptedArchive(data)
	if kind == "" {
		return
	}
	name := ""
	if _, params, err := e.Header.ContentDisposition(); err == nil {
		name = params["filename"]
	}
	if name == "" {
		if _, params, err := e.Header.ContentType(); err == nil {
			name = params["name"]
		}
	}
	if name == "" {
		name = "unnamed part"
	}
	w.found = append(w.found, encryptedPart{name: name, kind: kind})
}

// encryptedArchive inspects the leading bytes of a file and names the
// archive format when its headers say that content is encrypted.
func encryptedArchive(b []byte) string {
	switch {
	case bytes.HasPrefix(b, []byte("PK\x03\x04")):
		if zipEncrypted(b) {
			return "encrypted ZIP"
		}
	case bytes.HasPrefix(b, []byte("Rar!\x1a\x07\x01\x00")):
		if rar5Encrypted(b[8:]) {
			return "encrypted RAR"
		}
	case bytes.HasPrefix(b, []byte("Rar!\x1a\x07\x00")):
		if rar4Encrypted(b[7:]) {
			return "encrypted RAR"
		}
	}
	return ""
}

// zipEncrypted says whether any entry has bit 0 of the general purpose
// flags set (traditional PKWARE or AES encryption). The central directory
// is authoritative; when it cannot be read (the file was cut at
// archiveMax, or is damaged on purpose) the local file headers are
// scanned instead.
func zipEncrypted(b []byte) bool {
	if zr, err := zip.NewReader(bytes.NewReader(b), int64(len(b))); err == nil {
		for i, f := range zr.File {
			if i >= 10000 {
				break
			}
			if f.Flags&0x1 != 0 {
				return true
			}
		}
		return false
	}
	sig := []byte("PK\x03\x04")
	for off, n := 0, 0; off+30 <= len(b) && n < 10000; n++ {
		if !bytes.Equal(b[off:off+4], sig) {
			return false
		}
		flags := binary.LittleEndian.Uint16(b[off+6:])
		if flags&0x1 != 0 {
			return true
		}
		size := int(binary.LittleEndian.Uint32(b[off+18:]))
		nameLen := int(binary.LittleEndian.Uint16(b[off+26:]))
		extraLen := int(binary.LittleEndian.Uint16(b[off+28:]))
		next := off + 30 + nameLen + extraLen + size
		if flags&0x8 != 0 {
			// The size follows the data: look for the next header.
			i := bytes.Index(b[off+30:], sig)
			if i < 0 {
				return false
			}
			next = off + 30 + i
		}
		if next <= off || next > len(b) {
			return false
		}
		off = next
	}
	return false
}

// rar4Encrypted reads RAR 1.5-4.x blocks: the main header (0x73) with flag
// 0x80 encrypts all headers, a file header (0x74) with flag 0x04 is an
// encrypted file.
func rar4Encrypted(b []byte) bool {
	for off, n := 0, 0; off+7 <= len(b) && n < 1000; n++ {
		typ := b[off+2]
		flags := binary.LittleEndian.Uint16(b[off+3:])
		size := int(binary.LittleEndian.Uint16(b[off+5:]))
		switch {
		case typ == 0x73 && flags&0x80 != 0:
			return true
		case typ == 0x74 && flags&0x04 != 0:
			return true
		}
		if size < 7 {
			return false
		}
		next := off + size
		if flags&0x8000 != 0 && off+11 <= len(b) {
			next += int(binary.LittleEndian.Uint32(b[off+7:]))
		}
		if next <= off {
			return false
		}
		off = next
	}
	return false
}

// rar5Encrypted reads RAR 5 headers: an archive encryption header (type 4)
// encrypts all headers; a file header (type 2) with an encryption record
// (type 1) in its extra area is an encrypted file.
func rar5Encrypted(b []byte) bool {
	for off, n := 0, 0; off+5 < len(b) && n < 1000; n++ {
		p := off + 4 // header CRC32
		size, l := uvarint(b[p:])
		if l == 0 || size == 0 || size > uint64(len(b)) {
			return false
		}
		start := p + l
		end := start + int(size)
		if end > len(b) {
			end = len(b)
		}
		hdr := b[start:end]
		typ, l1 := uvarint(hdr)
		flags, l2 := uvarint(hdr[min(l1, len(hdr)):])
		if l1 == 0 || l2 == 0 {
			return false
		}
		q := l1 + l2
		var extra, data uint64
		if flags&0x1 != 0 {
			var l int
			extra, l = uvarint(hdr[min(q, len(hdr)):])
			q += l
		}
		if flags&0x2 != 0 {
			var l int
			data, l = uvarint(hdr[min(q, len(hdr)):])
			q += l
		}
		switch typ {
		case 4:
			return true
		case 2:
			if extra > 0 && extra <= uint64(len(hdr)) && start+int(size) <= len(b) && rar5HasEncryptionRecord(hdr[len(hdr)-int(extra):]) {
				return true
			}
		}
		next := start + int(size) + int(data)
		if data > uint64(len(b)) || next <= off {
			return false
		}
		off = next
	}
	return false
}

func rar5HasEncryptionRecord(extra []byte) bool {
	for p, n := 0, 0; p < len(extra) && n < 100; n++ {
		size, l := uvarint(extra[p:])
		if l == 0 || size == 0 {
			return false
		}
		typ, l2 := uvarint(extra[p+l:])
		if l2 == 0 {
			return false
		}
		if typ == 1 {
			return true
		}
		if size > uint64(len(extra)) {
			return false
		}
		p += l + int(size)
	}
	return false
}

// uvarint decodes RAR 5's variable-length integer (7 bits per byte, low
// first); l is 0 when the input ends early or the number is too long.
func uvarint(b []byte) (v uint64, l int) {
	for i := 0; i < len(b) && i < 10; i++ {
		v |= uint64(b[i]&0x7f) << (7 * i)
		if b[i]&0x80 == 0 {
			return v, i + 1
		}
	}
	return 0, 0
}
