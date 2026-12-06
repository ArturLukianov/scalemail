package extract

import (
	"path"
	"strings"

	"github.com/gabriel-vasile/mimetype"
)

// detectHead is how many leading bytes are kept for magic-byte detection;
// it matches mimetype's default read limit.
const detectHead = 3072

// extTypes maps the file name extensions worth checking to the media type
// the content should have. It is deliberately local: mime.TypeByExtension
// depends on the system's mime.types, which differs between the developer
// machine and the container.
var extTypes = map[string]string{
	".pdf": "application/pdf", ".rtf": "text/rtf",
	".doc": "application/msword", ".xls": "application/vnd.ms-excel", ".ppt": "application/vnd.ms-powerpoint",
	".docx": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".docm": "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	".xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	".xlsm": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	".pptx": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	".odt":  "application/vnd.oasis.opendocument.text", ".ods": "application/vnd.oasis.opendocument.spreadsheet",
	".zip": "application/zip", ".rar": "application/x-rar-compressed", ".7z": "application/x-7z-compressed",
	".gz": "application/gzip", ".tgz": "application/gzip", ".tar": "application/x-tar", ".bz2": "application/x-bzip2",
	".xz": "application/x-xz", ".cab": "application/vnd.ms-cab-compressed", ".iso": "application/x-iso9660-image",
	".exe": "application/vnd.microsoft.portable-executable", ".dll": "application/vnd.microsoft.portable-executable",
	".scr": "application/vnd.microsoft.portable-executable", ".msi": "application/x-ole-storage",
	".jpg": "image/jpeg", ".jpeg": "image/jpeg", ".png": "image/png", ".gif": "image/gif", ".bmp": "image/bmp",
	".tif": "image/tiff", ".tiff": "image/tiff", ".webp": "image/webp", ".svg": "image/svg+xml", ".ico": "image/x-icon",
	".htm": "text/html", ".html": "text/html", ".xml": "text/xml",
	".mp3": "audio/mpeg", ".wav": "audio/wav", ".mp4": "video/mp4",
	".ics": "text/calendar", ".eml": "message/rfc822",
}

// genericTypes say nothing about the content, so they never mismatch.
var genericTypes = map[string]bool{
	"application/octet-stream": true, "text/plain": true, "application/x-download": true,
	"application/force-download": true, "binary/octet-stream": true, "application/unknown": true,
}

// typeAliases maps declared types seen in mail to the names the detector
// uses, so that a different spelling is not taken for a mismatch.
var typeAliases = map[string]string{
	"image/jpg": "image/jpeg", "image/pjpeg": "image/jpeg", "image/x-png": "image/png",
	"application/x-pdf": "application/pdf", "application/x-zip-compressed": "application/zip",
	"application/x-zip": "application/zip", "application/x-gzip": "application/gzip",
	"application/x-msdownload":                                   "application/vnd.microsoft.portable-executable",
	"application/x-msdos-program":                                "application/vnd.microsoft.portable-executable",
	"application/x-dosexec":                                      "application/vnd.microsoft.portable-executable",
	"application/vnd.ms-word.document.macroenabled.12":           "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
	"application/vnd.ms-excel.sheet.macroenabled.12":             "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
	"application/vnd.ms-powerpoint.presentation.macroenabled.12": "application/vnd.openxmlformats-officedocument.presentationml.presentation",
	"text/htm": "text/html",
}

// detectType returns the media type found from the leading bytes, without
// parameters.
func detectType(head []byte) (*mimetype.MIME, string) {
	m := mimetype.Detect(head)
	t := m.String()
	if i := strings.IndexByte(t, ';'); i >= 0 {
		t = t[:i]
	}
	return m, t
}

// typeMismatch says whether the detected content contradicts the declared
// Content-Type or the file name extension. Related types count as agreeing
// in both directions (a .docx is a zip, a zip may be a .docx that the
// detector could not tell apart from the first bytes).
func typeMismatch(detected *mimetype.MIME, detectedType, declared, name string) bool {
	if genericTypes[detectedType] {
		return false
	}
	declared = strings.ToLower(strings.TrimSpace(declared))
	if a, ok := typeAliases[declared]; ok {
		declared = a
	}
	if declared != "" && !genericTypes[declared] && !related(detected, declared) {
		return true
	}
	if want, ok := extTypes[strings.ToLower(path.Ext(name))]; ok && !related(detected, want) {
		return true
	}
	return false
}

func related(detected *mimetype.MIME, want string) bool {
	for m := detected; m != nil; m = m.Parent() {
		if m.Is(want) {
			return true
		}
	}
	for m := mimetype.Lookup(want); m != nil; m = m.Parent() {
		if detected.Is(m.String()) {
			return true
		}
	}
	return false
}
