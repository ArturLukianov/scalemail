package store

import (
	"bufio"
	"bytes"
	"encoding/base64"
	"html"
	"io"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net/mail"
	"strings"
	"time"
	"unicode/utf8"

	"golang.org/x/text/encoding/htmlindex"

	"scalemail/internal/core"
)

// Bounds on what one message may put into the database. Everything here is
// attacker-controlled.
const (
	MaxBodyText     = 64 << 10
	MaxTextArtifact = 4 << 10
	maxValue        = 8 << 10 // other artifact values, evidence, header values
	maxShort        = 1 << 10 // titles, addresses, names
	maxHeaders      = 300
	maxFindings     = 500
	maxArtifacts    = 1000
	maxRuns         = 200
	maxMetrics      = 50
	maxAttrs        = 32
	maxRcpt         = 1000
	maxAnnotations  = 200
	maxPartRead     = 1 << 20
	maxPartDepth    = 5
)

var severityRank = map[string]int{"info": 1, "notice": 2, "warning": 3, "error": 4, "critical": 5}

// SeverityRank orders severity names; unknown names rank 0.
func SeverityRank(s string) int { return severityRank[s] }

func fromResult(r *core.Result) *Message {
	cm := r.Message
	received := cm.ReceivedAt
	if received.IsZero() {
		received = time.Now()
	}
	received = dbTime(received)

	headers := parseHeaders(cm.Raw)
	m := &Message{
		ID:             clean(cm.ID, maxShort),
		QueueID:        clean(cm.QueueID, maxShort),
		ReceivedAt:     received,
		Direction:      directionName(cm.Direction),
		ClientIP:       clean(cm.Envelope.ClientIP, maxShort),
		ClientHostname: clean(cm.Envelope.ClientHostname, maxShort),
		Helo:           clean(cm.Envelope.Helo, maxShort),
		MailFrom:       clean(cm.Envelope.MailFrom, maxShort),
		RcptTo:         cleanList(cm.Envelope.RcptTo, maxRcpt),
		TLS:            cm.Envelope.TLS,
		TLSVersion:     clean(cm.Envelope.TLSVersion, maxShort),
		TLSCipher:      clean(cm.Envelope.TLSCipher, maxShort),
		AuthUser:       clean(cm.Envelope.AuthUser, maxShort),
		HeaderFrom:     clean(firstHeader(headers, "From"), maxShort),
		Subject:        clean(firstHeader(headers, "Subject"), maxShort),
		Size:           int64(len(cm.Raw)),
		Score:          r.Verdict.Score,
		Disposition:    r.Verdict.Disposition.String(),
		Reason:         clean(r.Verdict.Reason, maxShort),
		Headers:        headers,
		Annotations:    cleanMap(cm.Annotations, maxAnnotations),
		Monitored:      r.Monitored,
		Trap:           cm.Annotations["trap"] == "true",
		ArchivePath:    clean(r.ArchivePath, maxShort),
	}
	m.BodyText, m.BodyTruncated = bodyText(cm)

	for i, f := range cm.Findings {
		if i == maxFindings {
			break
		}
		sev := severityName(f.Severity)
		if SeverityRank(sev) > SeverityRank(m.TopSeverity) {
			m.TopSeverity = sev
		}
		m.Findings = append(m.Findings, Finding{
			Seq:         i,
			RuleID:      clean(f.RuleID, maxShort),
			ReceivedAt:  received,
			Plugin:      clean(f.Plugin, maxShort),
			Severity:    sev,
			Score:       f.EffectiveScore(),
			Title:       clean(f.Title, maxShort),
			Evidence:    clean(f.Evidence, maxValue),
			ArtifactIDs: cleanList(f.ArtifactIDs, 100),
			Action:      actionName(f.Action),
		})
	}
	m.FindingsCount = len(cm.Findings)

	for _, a := range cm.Artifacts {
		if len(m.Artifacts) == maxArtifacts {
			break
		}
		if a.Type <= core.ArtifactUnspecified || a.Type > core.ArtifactText {
			continue
		}
		limit := maxValue
		if a.Type == core.ArtifactText {
			limit = MaxTextArtifact
		}
		m.Artifacts = append(m.Artifacts, Artifact{
			Seq:        len(m.Artifacts),
			ArtifactID: clean(a.ID, maxShort),
			Type:       a.Type.String(),
			Value:      clean(a.Value, limit),
			Normalized: clean(a.Normalized, limit),
			Source:     clean(a.Source, maxShort),
			Location:   clean(a.Location, maxShort),
			Attrs:      cleanMap(a.Attrs, maxAttrs),
		})
	}

	var first, last time.Time
	for i, run := range r.Runs {
		if i == maxRuns {
			break
		}
		pr := PluginRun{
			Seq:        i,
			Plugin:     clean(run.Plugin, maxShort),
			ReceivedAt: received,
			Phase:      run.Phase.String(),
			StartedAt:  dbTime(run.Started),
			DurationMs: float64(run.Duration) / float64(time.Millisecond),
			Skipped:    clean(run.Skipped, maxShort),
			Error:      clean(run.Error, maxValue),
			Findings:   run.Findings,
			Score:      run.Score,
		}
		for name, v := range run.Metrics {
			if len(pr.Metrics) == maxMetrics {
				break
			}
			pr.Metrics = append(pr.Metrics, RunMetric{Name: clean(name, 128), Value: v})
		}
		m.Runs = append(m.Runs, pr)
		if run.Skipped == "" && !run.Started.IsZero() {
			if first.IsZero() || run.Started.Before(first) {
				first = run.Started
			}
			if end := run.Started.Add(run.Duration); end.After(last) {
				last = end
			}
		}
	}
	if !first.IsZero() {
		m.ProcessingMs = float64(last.Sub(first)) / float64(time.Millisecond)
	} else {
		for _, run := range m.Runs {
			m.ProcessingMs += run.DurationMs
		}
	}
	return m
}

func directionName(d core.Direction) string {
	if d == core.Outbound {
		return "outbound"
	}
	// The architecture defines everything that is not outbound as inbound.
	return "inbound"
}

func severityName(s core.Severity) string {
	if s <= core.SeverityInfo || s > core.SeverityCritical {
		return "info"
	}
	return s.String()
}

func actionName(a core.Action) string {
	switch a {
	case core.ActionQuarantine:
		return "quarantine"
	case core.ActionReject:
		return "reject"
	}
	return "none"
}

// clean makes attacker text safe to store: valid UTF-8 (PostgreSQL refuses
// anything else), no NUL bytes, at most max bytes cut on a rune boundary.
func clean(s string, max int) string {
	if !utf8.ValidString(s) {
		s = strings.ToValidUTF8(s, "�")
	}
	if strings.IndexByte(s, 0) >= 0 {
		s = strings.ReplaceAll(s, "\x00", "")
	}
	return truncate(s, max)
}

func truncate(s string, max int) string {
	if len(s) <= max {
		return s
	}
	cut := max
	for cut > 0 && !utf8.RuneStart(s[cut]) {
		cut--
	}
	return s[:cut]
}

func cleanList(l []string, max int) StringList {
	out := make(StringList, 0, min(len(l), max))
	for _, s := range l {
		if len(out) == max {
			break
		}
		out = append(out, clean(s, maxShort))
	}
	return out
}

func cleanMap(m map[string]string, max int) map[string]string {
	if len(m) == 0 {
		return nil
	}
	out := make(map[string]string, min(len(m), max))
	for k, v := range m {
		if len(out) == max {
			break
		}
		out[clean(k, 128)] = clean(v, maxShort)
	}
	return out
}

var wordDecoder = &mime.WordDecoder{CharsetReader: charsetReader}

func charsetReader(charset string, input io.Reader) (io.Reader, error) {
	enc, err := htmlindex.Get(charset)
	if err != nil {
		return nil, err
	}
	return enc.NewDecoder().Reader(input), nil
}

// parseHeaders returns the top-level header fields in order, unfolded and
// with RFC 2047 words decoded. net/mail keeps them in a map and loses the
// order, which matters when reading Received chains.
func parseHeaders(raw []byte) []Header {
	end := bytes.Index(raw, []byte("\r\n\r\n"))
	if e := bytes.Index(raw, []byte("\n\n")); e >= 0 && (end < 0 || e < end) {
		end = e
	}
	if end < 0 {
		end = len(raw)
	}
	var out []Header
	sc := bufio.NewScanner(bytes.NewReader(raw[:end]))
	sc.Buffer(make([]byte, 0, 4096), 1<<20)
	add := func(line string) {
		if len(out) == maxHeaders {
			return
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok || name == "" || strings.ContainsAny(name, " \t") {
			return
		}
		value = strings.TrimSpace(value)
		if dec, err := wordDecoder.DecodeHeader(value); err == nil {
			value = dec
		}
		out = append(out, Header{Name: clean(name, 256), Value: clean(value, maxValue)})
	}
	var cur strings.Builder
	for sc.Scan() {
		line := strings.TrimRight(sc.Text(), "\r")
		if line != "" && (line[0] == ' ' || line[0] == '\t') {
			if cur.Len() < maxValue*2 {
				cur.WriteByte(' ')
				cur.WriteString(strings.TrimSpace(line))
			}
			continue
		}
		if cur.Len() > 0 {
			add(cur.String())
			cur.Reset()
		}
		cur.WriteString(line)
	}
	if cur.Len() > 0 {
		add(cur.String())
	}
	return out
}

func firstHeader(h []Header, name string) string {
	for _, f := range h {
		if strings.EqualFold(f.Name, name) {
			return f.Value
		}
	}
	return ""
}

// bodyText prefers the text artifacts of the extract plugin and falls back
// to a small MIME walk of its own when there are none.
func bodyText(m *core.Message) (string, bool) {
	var plain, htmlText []string
	for _, a := range m.Artifacts {
		if a.Type != core.ArtifactText {
			continue
		}
		switch a.Location {
		case "body.plain":
			plain = append(plain, a.Value)
		case "body.html":
			htmlText = append(htmlText, a.Value)
		}
	}
	text := strings.Join(plain, "\n\n")
	if text == "" {
		text = strings.Join(htmlText, "\n\n")
	}
	if text == "" {
		text = rawBodyText(m.Raw)
	}
	text = clean(text, len(text))
	if len(text) > MaxBodyText {
		return truncate(text, MaxBodyText), true
	}
	return text, false
}

func rawBodyText(raw []byte) string {
	msg, err := mail.ReadMessage(bytes.NewReader(raw))
	if err != nil {
		return ""
	}
	plain, htmlPart := walkPart(msg.Header, msg.Body, 0)
	if plain != "" {
		return plain
	}
	return stripTags(htmlPart)
}

// headerGetter is mail.Header or textproto.MIMEHeader.
type headerGetter interface{ Get(string) string }

// walkPart returns the first text/plain and the first text/html part found.
func walkPart(h headerGetter, body io.Reader, depth int) (plain, htmlPart string) {
	ct, params, err := mime.ParseMediaType(h.Get("Content-Type"))
	if err != nil {
		ct, params = "text/plain", map[string]string{}
	}
	if strings.HasPrefix(ct, "multipart/") {
		if depth >= maxPartDepth || params["boundary"] == "" {
			return "", ""
		}
		mr := multipart.NewReader(body, params["boundary"])
		for i := 0; i < 50; i++ {
			p, err := mr.NextRawPart()
			if err != nil {
				break
			}
			pl, ht := walkPart(p.Header, p, depth+1)
			if plain == "" {
				plain = pl
			}
			if htmlPart == "" {
				htmlPart = ht
			}
			if plain != "" {
				break
			}
		}
		return plain, htmlPart
	}
	if ct != "text/plain" && ct != "text/html" {
		return "", ""
	}
	if strings.HasPrefix(strings.ToLower(h.Get("Content-Disposition")), "attachment") {
		return "", ""
	}
	var r io.Reader = io.LimitReader(body, maxPartRead)
	switch strings.ToLower(strings.TrimSpace(h.Get("Content-Transfer-Encoding"))) {
	case "base64":
		r = base64.NewDecoder(base64.StdEncoding, newlineStripper{r})
	case "quoted-printable":
		r = quotedprintable.NewReader(r)
	}
	if cs := params["charset"]; cs != "" && !strings.EqualFold(cs, "utf-8") && !strings.EqualFold(cs, "us-ascii") {
		if dr, err := charsetReader(cs, r); err == nil {
			r = dr
		}
	}
	data, _ := io.ReadAll(io.LimitReader(r, maxPartRead))
	if ct == "text/html" {
		return "", string(data)
	}
	return string(data), ""
}

// newlineStripper drops line breaks so that base64 bodies decode.
type newlineStripper struct{ r io.Reader }

func (n newlineStripper) Read(p []byte) (int, error) {
	for {
		c, err := n.r.Read(p)
		j := 0
		for _, b := range p[:c] {
			if b != '\r' && b != '\n' && b != ' ' && b != '\t' {
				p[j] = b
				j++
			}
		}
		if j > 0 || err != nil {
			return j, err
		}
	}
}

// stripTags is a crude HTML to text conversion for the fallback only; the
// result is shown as text, never rendered.
func stripTags(s string) string {
	var b strings.Builder
	inTag := false
	for _, r := range s {
		switch {
		case r == '<':
			inTag = true
		case r == '>' && inTag:
			inTag = false
			b.WriteByte(' ')
		case !inTag:
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(html.UnescapeString(b.String()))
}
