package milter

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"

	"scalemail/internal/core"
)

// The two stores below stand in until the database and the quarantine of
// work package 7 exist. They are deliberately minimal.

// LogRecorder writes one structured log line per message.
type LogRecorder struct{ Log *slog.Logger }

func (r LogRecorder) Record(_ context.Context, res *core.Result) error {
	m := res.Message
	rules := make([]string, 0, len(m.Findings))
	for _, f := range m.Findings {
		rules = append(rules, f.RuleID)
	}
	var failed []string
	for _, run := range res.Runs {
		if run.Error != "" {
			failed = append(failed, run.Plugin)
		}
	}
	r.Log.Info("message",
		"id", m.ID,
		"queue_id", m.QueueID,
		"direction", m.Direction.String(),
		"client_ip", m.Envelope.ClientIP,
		"client_host", m.Envelope.ClientHostname,
		"helo", m.Envelope.Helo,
		"tls", m.Envelope.TLSVersion,
		"authenticated", m.Envelope.AuthUser != "",
		"mail_from", m.Envelope.MailFrom,
		"rcpt_count", len(m.Envelope.RcptTo),
		"size", len(m.Raw),
		"disposition", res.Verdict.Disposition.String(),
		"score", res.Verdict.Score,
		"reason", res.Verdict.Reason,
		"rules", rules,
		"failed_plugins", failed,
	)
	return nil
}

// DirQuarantine keeps held messages as <Dir>/<id>.eml.
type DirQuarantine struct{ Dir string }

var ErrNotImplemented = errors.New("quarantine: release is not implemented before the store exists (work package 7)")

// IDs come from the gateway, but Release and Delete will be called with IDs
// from the API; never let one name a path outside Dir.
var validID = regexp.MustCompile(`^[0-9A-Za-z]{1,64}$`)

func (q DirQuarantine) path(id string) (string, error) {
	if !validID.MatchString(id) {
		return "", fmt.Errorf("quarantine: invalid message ID %q", id)
	}
	return filepath.Join(q.Dir, id+".eml"), nil
}

func (q DirQuarantine) Hold(_ context.Context, m *core.Message) error {
	p, err := q.path(m.ID)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(q.Dir, 0o750); err != nil {
		return fmt.Errorf("quarantine: %w", err)
	}
	// Write to a temporary name first so a crash never leaves half a
	// message under the real name.
	tmp := p + ".tmp"
	f, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return fmt.Errorf("quarantine: %w", err)
	}
	_, werr := f.Write(m.Raw)
	serr := f.Sync()
	cerr := f.Close()
	if err := errors.Join(werr, serr, cerr); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("quarantine: %w", err)
	}
	if err := os.Rename(tmp, p); err != nil {
		os.Remove(tmp)
		return fmt.Errorf("quarantine: %w", err)
	}
	return nil
}

func (q DirQuarantine) Release(context.Context, string) error { return ErrNotImplemented }

func (q DirQuarantine) Delete(_ context.Context, id string) error {
	p, err := q.path(id)
	if err != nil {
		return err
	}
	if err := os.Remove(p); err != nil {
		return fmt.Errorf("quarantine: %w", err)
	}
	return nil
}
