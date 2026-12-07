package extract

import (
	"bytes"
	"path"
	"strconv"
	"strings"

	"scalemail/internal/core"
)

// scanKind is the kind of static inspection an attachment gets.
type scanKind int

const (
	kindNone scanKind = iota
	kindHTML
	kindZIP
	kindPDF
	kindICS
)

// maxAttachmentText caps the text artifact made from one attachment.
const maxAttachmentText = 64 << 10

// scanKindOf decides from the declared type, the file name and, when
// given, the first bytes of the content.
func scanKindOf(pt *part, head []byte) scanKind {
	ext := strings.ToLower(path.Ext(pt.Filename))
	switch {
	case icsLike(pt):
		return kindICS
	case pt.MediaType == "text/html" || pt.MediaType == "application/xhtml+xml" || pt.MediaType == "image/svg+xml":
		return kindHTML
	case ext == ".htm" || ext == ".html" || ext == ".shtml" || ext == ".xhtml" || ext == ".svg" || ext == ".mht" || ext == ".mhtml":
		return kindHTML
	case pt.MediaType == "application/pdf" || ext == ".pdf":
		return kindPDF
	case pt.MediaType == "application/zip" || pt.MediaType == "application/x-zip-compressed" || ext == ".zip":
		return kindZIP
	}
	if head == nil {
		return kindNone
	}
	switch {
	case bytes.HasPrefix(head, []byte("PK\x03\x04")):
		return kindZIP
	case bytes.HasPrefix(head, []byte("%PDF-")):
		return kindPDF
	}
	lower := bytes.ToLower(head[:min(len(head), 1024)])
	if bytes.Contains(lower, []byte("<html")) || bytes.Contains(lower, []byte("<svg")) || bytes.Contains(lower, []byte("<script")) {
		return kindHTML
	}
	return kindNone
}

// inspect adds attributes to the attachment and returns the artifacts its
// content yields: the readable text of HTML, PDF and calendar files (type
// text, location attachment:<name>) and the members of a ZIP archive (type
// attachment, attribute archive=<name>).
func (p *MIME) inspect(kind scanKind, pt *part, name string, data []byte, detectedType string, attrs map[string]string) []core.Artifact {
	loc := "attachment:" + name
	maxText := min(maxAttachmentText, p.lim.MaxTextBytes)
	textArtifact := func(text string, extra map[string]string) []core.Artifact {
		text = strings.TrimSpace(strings.ToValidUTF8(text, "\uFFFD"))
		if text == "" && extra["hidden_text"] == "" {
			return nil
		}
		a := map[string]string{"part": pt.Path}
		for k, v := range extra {
			a[k] = v
		}
		if len(text) > maxText {
			text = clip(text, maxText)
			a["truncated"] = "true"
		}
		return []core.Artifact{{Type: core.ArtifactText, Value: text, Location: loc, Attrs: a}}
	}
	switch kind {
	case kindHTML:
		src := strings.ToValidUTF8(string(data), "�")
		analyzeActive(src).attrs(attrs)
		res := analyzeHTML(src, maxText)
		extra := map[string]string{}
		if res.Hidden != "" {
			extra["hidden_text"] = res.Hidden
		}
		return textArtifact(res.Text, extra)
	case kindICS:
		return textArtifact(icsText(strings.ToValidUTF8(string(data), "�"), maxText), map[string]string{"calendar": "true"})
	case kindPDF:
		info := scanPDF(data, p.lim.MaxImageBytes, p.lim.MaxImagePixels)
		if len(info.URIs) > 0 {
			attrs["pdf_links"] = strconv.Itoa(len(info.URIs))
		}
		for k, on := range map[string]bool{"pdf_javascript": info.JavaScript, "pdf_launch": info.Launch,
			"pdf_auto_action": info.OpenAction, "pdf_embedded_file": info.Embedded, "pdf_encrypted": info.Encrypted} {
			if on {
				attrs[k] = "true"
			}
		}
		if n := len(info.Images) + len(info.JPEGs); n > 0 {
			attrs["pdf_images"] = strconv.Itoa(n)
		}
		return textArtifact(info.Text, nil)
	case kindZIP:
		if detectedType != "application/zip" {
			return nil // a .docx, a .jar, or not a ZIP at all
		}
		members, more := listZip(data, name)
		if len(members) == 0 {
			return nil
		}
		attrs["members"] = strconv.Itoa(len(members))
		if more {
			attrs["members_truncated"] = "true"
		}
		var out []core.Artifact
		for _, m := range members {
			ma := map[string]string{"archive": sanitize(name, 255), "size": strconv.FormatUint(m.Size, 10), "part": pt.Path}
			if m.Encrypted {
				ma["encrypted"] = "true"
				attrs["encrypted"] = "true"
			} else if len(m.Head) > 0 {
				det, dt := detectType(m.Head)
				ma["detected_type"] = dt
				if ext := det.Extension(); ext != "" {
					ma["detected_ext"] = ext
				}
				if typeMismatch(det, dt, "", m.Name) {
					ma["type_mismatch"] = "true"
				}
			}
			out = append(out, core.Artifact{Type: core.ArtifactAttachment, Value: sanitize(m.Name, 255), Location: "attachment", Attrs: ma})
		}
		return out
	}
	return nil
}
