package extract

import (
	"path"
	"strings"
)

// icsLike selects calendar data: invitations are a way to put a link and
// pressure wording into a mailbox, and some clients add the event to the
// calendar before the message is even opened.
func icsLike(pt *part) bool {
	switch pt.MediaType {
	case "text/calendar", "application/ics", "text/x-vcalendar", "application/x-ical":
		return true
	}
	switch strings.ToLower(path.Ext(pt.Filename)) {
	case ".ics", ".ical", ".ifb", ".vcs":
		return true
	}
	return false
}

// icsText unfolds an iCalendar object (RFC 5545 3.1: a line break followed
// by a space or tab continues the line, which cuts long URLs in two) and
// returns the reader-facing properties (SUMMARY, DESCRIPTION, LOCATION,
// URL, ATTACH, X-ALT-DESC) with their text escapes undone, one per line.
func icsText(src string, maxBytes int) string {
	src = strings.ReplaceAll(src, "\r\n", "\n")
	src = strings.ReplaceAll(src, "\n ", "")
	src = strings.ReplaceAll(src, "\n\t", "")
	var b strings.Builder
	for _, line := range strings.Split(src, "\n") {
		if b.Len() >= maxBytes {
			break
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		prop, _, _ := strings.Cut(name, ";")
		switch strings.ToUpper(strings.TrimSpace(prop)) {
		case "SUMMARY", "DESCRIPTION", "LOCATION", "URL", "ATTACH", "X-ALT-DESC", "COMMENT":
		default:
			continue
		}
		value = strings.NewReplacer(`\n`, "\n", `\N`, "\n", `\,`, ",", `\;`, ";", `\\`, `\`).Replace(value)
		b.WriteString(value)
		b.WriteString("\n")
	}
	return clip(b.String(), maxBytes)
}
