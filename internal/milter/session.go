package milter

import (
	"bytes"
	"context"
	"net/textproto"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/d--j/go-milter"

	"scalemail/internal/core"
	"scalemail/internal/pipeline"
)

// SubjectTag is put in front of the subject of tagged mail.
const SubjectTag = "[SUSPICIOUS]"

// session is one milter connection, which Postfix opens per SMTP connection.
// It can carry several messages one after another, never two at once.
type session struct {
	milter.NoOpMilter
	s            *Server
	leadingSpace bool // the MTA keeps the space after the header colon

	// connection
	clientIP, clientHost, helo string

	// transaction, reset by finish
	active   bool
	env      core.Envelope
	buf      bytes.Buffer
	tooBig   bool
	subject  string // raw value of the first Subject header
	hasSubj  bool
	supplied map[string]int // our headers the sender wrote, by canonical name
	// authserv-ids of the Authentication-Results headers the sender wrote,
	// in order; position i is header index i+1.
	authResults []string
}

const authResultsHeader = "Authentication-Results"

func (t *session) Connect(host, _ string, _ uint16, addr string, _ milter.Modifier) (*milter.Response, error) {
	t.clientIP = addr
	// Postfix says "unknown" when the reverse lookup failed or did not
	// match the forward lookup.
	if host != "unknown" && !strings.HasPrefix(host, "[") {
		t.clientHost = host
	}
	return milter.RespContinue, nil
}

func (t *session) Helo(name string, _ milter.Modifier) (*milter.Response, error) {
	t.helo = name
	return milter.RespContinue, nil
}

func (t *session) MailFrom(from, esmtpArgs string, m milter.Modifier) (*milter.Response, error) {
	t.finish()
	if !t.s.begin() {
		return milter.RespTempFail, nil
	}
	t.active = true
	tlsVersion := m.Get(milter.MacroTlsVersion)
	t.env = core.Envelope{
		ClientIP:       t.clientIP,
		ClientHostname: t.clientHost,
		Helo:           t.helo,
		MailFrom:       milter.RemoveAngle(from),
		TLS:            tlsVersion != "",
		TLSVersion:     tlsVersion,
		TLSCipher:      m.Get(milter.MacroCipher),
		AuthUser:       m.Get(milter.MacroAuthAuthen),
	}
	if size := declaredSize(esmtpArgs); size > 0 {
		// One allocation of the right size instead of doubling up to it.
		t.buf.Grow(min(size+16<<10, t.s.cfg.MaxMessageBytes))
	}
	return milter.RespContinue, nil
}

// declaredSize reads the SIZE= parameter of MAIL FROM (RFC 1870).
func declaredSize(esmtpArgs string) int {
	for _, arg := range strings.Fields(esmtpArgs) {
		if k, v, ok := strings.Cut(arg, "="); ok && strings.EqualFold(k, "SIZE") {
			n, err := strconv.Atoi(v)
			if err == nil && n > 0 {
				return n
			}
		}
	}
	return 0
}

func (t *session) RcptTo(rcpt, _ string, _ milter.Modifier) (*milter.Response, error) {
	if len(t.env.RcptTo) < maxRecipients {
		t.env.RcptTo = append(t.env.RcptTo, milter.RemoveAngle(rcpt))
	}
	return milter.RespContinue, nil
}

func (t *session) Header(name, value string, _ milter.Modifier) (*milter.Response, error) {
	if !t.leadingSpace && (value == "" || value[0] != '\t') {
		// Rebuild the header as the client sent it.
		value = " " + value
	}
	value = crlf(value)
	if t.fits(len(name) + len(value) + 3) {
		t.buf.WriteString(name)
		t.buf.WriteByte(':')
		t.buf.WriteString(value)
		t.buf.WriteString("\r\n")
	}

	if !t.hasSubj && strings.EqualFold(name, "Subject") {
		t.subject, t.hasSubj = value, true
	}
	if strings.EqualFold(name, authResultsHeader) && len(t.authResults) < maxTrackedHeaders {
		t.authResults = append(t.authResults, authservID(value))
	}
	if hasPrefixFold(name, t.s.cfg.HeaderPrefix+"-") {
		if t.supplied == nil {
			t.supplied = map[string]int{}
		}
		t.supplied[textproto.CanonicalMIMEHeaderKey(name)]++
	}
	return milter.RespContinue, nil
}

func (t *session) Headers(_ milter.Modifier) (*milter.Response, error) {
	if t.fits(2) {
		t.buf.WriteString("\r\n")
	}
	return milter.RespContinue, nil
}

func (t *session) BodyChunk(chunk []byte, _ milter.Modifier) (*milter.Response, error) {
	if t.fits(len(chunk)) {
		t.buf.Write(chunk)
	}
	return milter.RespContinue, nil
}

func (t *session) fits(n int) bool {
	if t.tooBig || t.buf.Len()+n > t.s.cfg.MaxMessageBytes {
		t.tooBig = true
		return false
	}
	return true
}

func (t *session) EndOfMessage(m milter.Modifier) (*milter.Response, error) {
	defer t.finish()
	cfg := t.s.cfg
	if t.tooBig {
		cfg.Log.Warn("message too big for the gateway", "queue_id", m.Get(milter.MacroQueueId), "limit", cfg.MaxMessageBytes)
		return milter.RejectWithCodeAndReason(552, "5.3.4 Message too big")
	}

	msg := &core.Message{
		ID:         pipeline.NewID(),
		QueueID:    m.Get(milter.MacroQueueId),
		ReceivedAt: time.Now(),
		Direction:  pipeline.DirectionOf(t.env),
		Envelope:   t.env,
		Raw:        t.buf.Bytes(),
	}
	// Not the connection's context: a message that has started is finished
	// even while the gateway shuts down.
	ctx, cancel := context.WithTimeout(context.Background(), cfg.MessageTimeout)
	defer cancel()

	res := cfg.Pipeline.Process(ctx, msg)
	if cfg.Archive != nil {
		// Best effort: a full disk must not stop the mail.
		if rel, aerr := cfg.Archive.Store(msg); aerr != nil {
			cfg.Log.Error("archiving message failed", "message", msg.ID, "error", aerr)
		} else {
			res.ArchivePath = rel
		}
	}
	resp, err := t.act(ctx, m, res)

	if cfg.Recorder != nil {
		if rerr := cfg.Recorder.Record(ctx, res); rerr != nil {
			cfg.Log.Error("recording message failed", "message", msg.ID, "error", rerr)
		}
	}
	return resp, err
}

// act carries out the verdict. It may downgrade it to tempfail when the
// verdict cannot be carried out, so the result is recorded afterwards.
func (t *session) act(ctx context.Context, m milter.Modifier, res *core.Result) (*milter.Response, error) {
	msg, v := res.Message, &res.Verdict
	if t.s.cfg.Monitor {
		return t.monitor(m, res)
	}
	switch v.Disposition {
	case core.Accept, core.Tag:
		if msg.Annotations[DiscardAnnotation] == "true" {
			// Report mail with posture.reports.deliver: false, addressed
			// only to report addresses: parsed, recorded, not delivered.
			return milter.RespDiscard, nil
		}
		if err := t.annotate(m, res); err != nil {
			// The connection to Postfix is most likely broken; Postfix
			// applies milter_default_action (tempfail).
			v.Disposition, v.Reason = core.TempFail, "adding headers failed"
			return nil, err
		}
		return milter.RespAccept, nil
	case core.Quarantine:
		if t.s.cfg.Quarantine == nil {
			v.Disposition, v.Reason = core.TempFail, "no quarantine store"
			return tempfail(msg.ID)
		}
		if err := t.s.cfg.Quarantine.Hold(ctx, msg); err != nil {
			t.s.cfg.Log.Error("quarantine failed", "message", msg.ID, "error", err)
			v.Disposition, v.Reason = core.TempFail, "quarantine failed"
			return tempfail(msg.ID)
		}
		// Postfix answers 250 and drops the message; we hold the copy.
		return milter.RespDiscard, nil
	case core.Reject:
		// No rule details: they would tell an attacker what to change.
		return milter.RejectWithCodeAndReason(550, "5.7.1 Message rejected, reference "+msg.ID)
	default:
		return tempfail(msg.ID)
	}
}

// monitor carries out policy.mode monitor: the verdict stays as the
// pipeline gave it (what enforce mode would have done), and the message
// is delivered with the usual headers whatever it is, so the whole message
// is kept and the sender learns nothing. Nothing is held in quarantine:
// the message is in the mailbox (and the archive), and a held copy could
// only be delivered a second time.
func (t *session) monitor(m milter.Modifier, res *core.Result) (*milter.Response, error) {
	if res.Message.Annotations[DiscardAnnotation] == "true" && res.Verdict.Disposition <= core.Tag {
		return milter.RespDiscard, nil
	}
	res.Monitored = true
	if err := t.annotate(m, res); err != nil {
		res.Monitored = false
		res.Verdict.Disposition, res.Verdict.Reason = core.TempFail, "adding headers failed"
		return nil, err
	}
	return milter.RespAccept, nil
}

// DiscardAnnotation set to "true" by a built-in plugin makes the milter
// accept and drop a message that would be delivered (the reports plugin).
const DiscardAnnotation = "reports.discard"

func tempfail(id string) (*milter.Response, error) {
	return milter.RejectWithCodeAndReason(451, "4.7.1 Temporary failure, try again later, reference "+id)
}

func (t *session) annotate(m milter.Modifier, res *core.Result) error {
	prefix := t.s.cfg.HeaderPrefix
	// Remove our headers the sender wrote himself, so nobody downstream
	// trusts a forged verdict. Highest index first, so the lower indexes
	// stay valid whichever way the MTA counts deleted headers.
	for _, name := range sortedKeys(t.supplied) {
		for i := t.supplied[name]; i >= 1; i-- {
			if err := m.ChangeHeader(i, name, ""); err != nil {
				return err
			}
		}
	}

	if res.Verdict.Disposition == core.Tag && !strings.HasPrefix(strings.TrimSpace(t.subject), SubjectTag) {
		subj := SubjectTag + " " + strings.TrimLeft(t.subject, " \t")
		if !t.hasSubj {
			if err := m.AddHeader("Subject", t.hv(SubjectTag)); err != nil {
				return err
			}
		} else if err := m.ChangeHeader(1, "Subject", t.hv(strings.TrimRight(subj, " "))); err != nil {
			return err
		}
	}

	// Header annotations go on top, where Authentication-Results and
	// DKIM-Signature belong. The pipeline has already dropped those of
	// remote plugins.
	ann := res.Message.Annotations
	var headers [][2]string
	ours := map[string]bool{} // authserv-ids of the Authentication-Results we add
	for _, k := range sortedKeys(ann) {
		name, ok := strings.CutPrefix(k, pipeline.HeaderAnnotationPrefix)
		if !ok || !validHeaderName(name) || hasPrefixFold(name, prefix+"-") {
			continue
		}
		if strings.EqualFold(name, authResultsHeader) {
			if id := authservID(ann[k]); id != "" {
				ours[id] = true
			}
		}
		headers = append(headers, [2]string{name, ann[k]})
	}
	// RFC 8601, section 5: Authentication-Results the sender wrote with our
	// authserv-id are forgeries and go before ours are added (inserting on
	// top first would shift the indexes). Highest index first, as above.
	for i := len(t.authResults); i >= 1; i-- {
		if id := t.authResults[i-1]; id != "" && ours[id] {
			if err := m.ChangeHeader(i, authResultsHeader, ""); err != nil {
				return err
			}
		}
	}
	for _, h := range headers {
		if err := m.InsertHeader(0, h[0], t.hv(fold(h[0], h[1]))); err != nil {
			return err
		}
	}

	for _, h := range [][2]string{
		{prefix + "-ID", res.Message.ID},
		{prefix + "-Score", strconv.Itoa(res.Verdict.Score)},
		{prefix + "-Verdict", res.Verdict.Disposition.String()},
	} {
		if err := m.AddHeader(h[0], t.hv(h[1])); err != nil {
			return err
		}
	}
	if res.Monitored {
		// The verdict above was not carried out.
		return m.AddHeader(prefix+"-Mode", t.hv("monitor"))
	}
	return nil
}

// hv formats a header value for the MTA: with the leading space when the MTA
// takes values literally.
func (t *session) hv(v string) string {
	if t.leadingSpace {
		return " " + v
	}
	return v
}

func (t *session) Abort(_ milter.Modifier) error {
	t.finish()
	return nil
}

func (t *session) Cleanup(_ milter.Modifier) {
	t.finish()
}

// finish forgets the transaction. The buffer is dropped, not reset, so a
// 25 MB message does not stay allocated for the life of the connection.
func (t *session) finish() {
	if t.active {
		t.s.end()
	}
	t.active = false
	t.env = core.Envelope{}
	t.buf = bytes.Buffer{}
	t.tooBig = false
	t.subject, t.hasSubj = "", false
	t.supplied = nil
	t.authResults = nil
}

// crlf turns the line breaks of a folded header value into CRLF; MTAs pass
// them as LF.
func crlf(v string) string {
	if !strings.ContainsAny(v, "\r\n") {
		return v
	}
	v = strings.ReplaceAll(v, "\r\n", "\n")
	return strings.ReplaceAll(v, "\n", "\r\n")
}

func hasPrefixFold(s, prefix string) bool {
	return len(s) >= len(prefix) && strings.EqualFold(s[:len(prefix)], prefix)
}

func validHeaderName(name string) bool {
	if name == "" || len(name) > 76 {
		return false
	}
	for i := 0; i < len(name); i++ {
		if c := name[i]; c <= ' ' || c >= 0x7f || c == ':' {
			return false
		}
	}
	return true
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
