package heuristics

import (
	"strings"

	"scalemail/internal/core"
)

// executableExts run code when opened on Windows, macOS or with a common
// runtime, or are disk images and shortcuts used to get such files past
// the "downloaded from the internet" mark.
var executableExts = map[string]bool{
	"exe": true, "scr": true, "com": true, "pif": true, "cpl": true, "msi": true, "msp": true, "msc": true,
	"bat": true, "cmd": true, "ps1": true, "psm1": true, "vbs": true, "vbe": true, "js": true, "jse": true,
	"wsf": true, "wsh": true, "hta": true, "lnk": true, "url": true, "scf": true, "jar": true, "reg": true,
	"dll": true, "appx": true, "msix": true, "appxbundle": true, "application": true, "gadget": true,
	"iso": true, "img": true, "vhd": true, "vhdx": true, "xll": true, "chm": true, "inf": true,
	"app": true, "pkg": true, "dmg": true, "command": true, "sh": true, "elf": true, "apk": true,
}

// executableTypes are detected content types of programs.
var executableTypes = map[string]bool{
	"application/vnd.microsoft.portable-executable": true, "application/x-msdownload": true,
	"application/x-dosexec": true, "application/x-elf": true, "application/x-executable": true,
	"application/x-sharedlib": true, "application/x-mach-binary": true, "application/x-ms-shortcut": true,
	"application/x-msi": true, "application/x-ms-installer": true, "application/jar": true,
	"application/java-archive": true, "application/x-java-applet": true,
	"application/vnd.android.package-archive": true, "application/x-iso9660-image": true,
}

// decoyExts are what an executable pretends to be in invoice.pdf.exe.
var decoyExts = map[string]bool{
	"pdf": true, "doc": true, "docx": true, "xls": true, "xlsx": true, "ppt": true, "pptx": true,
	"rtf": true, "txt": true, "csv": true, "odt": true, "ods": true, "jpg": true, "jpeg": true,
	"png": true, "gif": true, "bmp": true, "tif": true, "tiff": true, "mp3": true, "mp4": true,
	"wav": true, "avi": true, "mov": true, "zip": true, "rar": true, "html": true, "htm": true,
	"eml": true, "msg": true, "xml": true, "json": true, "ics": true,
}

// macroExts are Office formats that can carry VBA macros: the
// macro-enabled Open XML formats and the legacy binary ones.
var macroExts = map[string]bool{
	"docm": true, "dotm": true, "xlsm": true, "xltm": true, "xlam": true, "xlsb": true, "pptm": true,
	"potm": true, "ppam": true, "ppsm": true, "sldm": true, "doc": true, "dot": true, "xls": true,
	"xlt": true, "xla": true, "ppt": true, "pot": true, "pps": true,
}

// macroTypes are declared or detected types of those formats.
var macroTypes = map[string]bool{
	"application/msword": true, "application/vnd.ms-excel": true, "application/vnd.ms-powerpoint": true,
	"application/vnd.ms-word.document.macroenabled.12":           true,
	"application/vnd.ms-word.template.macroenabled.12":           true,
	"application/vnd.ms-excel.sheet.macroenabled.12":             true,
	"application/vnd.ms-excel.template.macroenabled.12":          true,
	"application/vnd.ms-excel.addin.macroenabled.12":             true,
	"application/vnd.ms-excel.sheet.binary.macroenabled.12":      true,
	"application/vnd.ms-powerpoint.presentation.macroenabled.12": true,
	"application/vnd.ms-powerpoint.slideshow.macroenabled.12":    true,
	"application/vnd.ms-powerpoint.addin.macroenabled.12":        true,
	"application/vnd.ms-powerpoint.template.macroenabled.12":     true,
}

var htmlExts = map[string]bool{
	"htm": true, "html": true, "shtml": true, "shtm": true, "xhtml": true, "svg": true, "svgz": true,
	"mht": true, "mhtml": true,
}

var htmlTypes = map[string]bool{"text/html": true, "image/svg+xml": true, "application/xhtml+xml": true}

// fileName is an attachment name as Windows would treat it: trailing dots
// and spaces are dropped, so "invoice.exe." runs as an .exe.
func fileName(name string) string {
	return strings.ToLower(strings.TrimRight(name, ". \t"))
}

// extensions returns the last and the second-to-last extension, lower case.
func extensions(name string) (last, prev string) {
	n := fileName(name)
	i := strings.LastIndexByte(n, '.')
	if i < 0 {
		return "", ""
	}
	last = n[i+1:]
	n = strings.TrimRight(n[:i], " _-")
	if j := strings.LastIndexByte(n, '.'); j >= 0 {
		prev = n[j+1:]
	}
	return last, prev
}

func contentType(a core.Artifact) string {
	t, _, _ := strings.Cut(strings.ToLower(a.Attrs["content_type"]), ";")
	return strings.TrimSpace(t)
}

func (p *Plugin) attachmentExecutable(v *view) hit {
	var h hit
	for _, a := range v.of(core.ArtifactAttachment) {
		last, _ := extensions(a.Value)
		switch dt := a.Attrs["detected_type"]; {
		case executableExts[last]:
			h.add(a.Value+" (."+last+")", a.ID)
		case executableTypes[dt]:
			h.add(a.Value+" (content is "+dt+")", a.ID)
		}
	}
	return h
}

// bidiControls reorder text on screen: "invoice‮fdp.exe" shows as
// "invoiceexe.pdf".
func hasBidiControl(s string) bool {
	for _, r := range s {
		if r >= 0x202A && r <= 0x202E || r >= 0x2066 && r <= 0x2069 || r == 0x200E || r == 0x200F {
			return true
		}
	}
	return false
}

func (p *Plugin) attachmentDoubleExt(v *view) hit {
	var h hit
	for _, a := range v.of(core.ArtifactAttachment) {
		last, prev := extensions(a.Value)
		switch {
		case hasBidiControl(a.Value):
			h.add(a.Value+" (bidirectional control characters in the name)", a.ID)
		case executableExts[last] && decoyExts[prev]:
			h.add(a.Value+" (."+prev+" in front of ."+last+")", a.ID)
		case executableExts[last] && strings.Contains(a.Value, "    "):
			// Padding that pushes the real extension out of view.
			h.add(a.Value+" (spaces in front of ."+last+")", a.ID)
		}
	}
	return h
}

// sameTypes are declared types that extract-mime takes for a mismatch with
// what it detects, although they name the same format.
var sameTypes = map[[2]string]bool{
	{"application/ics", "text/calendar"}:    true,
	{"text/x-vcalendar", "text/calendar"}:   true,
	{"application/x-ical", "text/calendar"}: true,
	{"text/x-vcard", "text/vcard"}:          true,
	{"text/directory", "text/vcard"}:        true,
}

func (p *Plugin) attachmentTypeMismatch(v *view) hit {
	var h hit
	for _, a := range v.of(core.ArtifactAttachment) {
		if a.Attrs["type_mismatch"] == "true" && !sameTypes[[2]string{contentType(a), a.Attrs["detected_type"]}] {
			declared := contentType(a)
			if declared == "" {
				declared = "unspecified"
			}
			h.add(a.Value+": declared "+declared+", content is "+a.Attrs["detected_type"], a.ID)
		}
	}
	return h
}

func (p *Plugin) attachmentMacro(v *view) hit {
	var h hit
	for _, a := range v.of(core.ArtifactAttachment) {
		last, _ := extensions(a.Value)
		ct, dt := contentType(a), a.Attrs["detected_type"]
		switch {
		case macroExts[last]:
			h.add(a.Value+" (."+last+")", a.ID)
		case macroTypes[ct]:
			h.add(a.Value+" (declared "+ct+")", a.ID)
		case macroTypes[dt]:
			h.add(a.Value+" (content is "+dt+")", a.ID)
		}
	}
	return h
}

func (p *Plugin) htmlAttachment(v *view) hit {
	var h hit
	for _, a := range v.of(core.ArtifactAttachment) {
		last, _ := extensions(a.Value)
		ct, dt := contentType(a), a.Attrs["detected_type"]
		switch {
		case htmlExts[last]:
			h.add(a.Value, a.ID)
		case htmlTypes[ct] || htmlTypes[dt]:
			h.add(a.Value+" ("+firstNonEmpty(dt, ct)+")", a.ID)
		}
	}
	return h
}

func firstNonEmpty(s ...string) string {
	for _, x := range s {
		if x != "" {
			return x
		}
	}
	return ""
}
