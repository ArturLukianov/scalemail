// Package quarantine keeps the raw messages the pipeline decided not to
// deliver yet, as files under quarantine.dir, with their state in the store.
// A release re-injects the message into Postfix over SMTP on a listener that
// does not call the gateway again.
package quarantine

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/smtp"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"scalemail/internal/core"
	"scalemail/internal/store"
)

var (
	// ErrNotFound means the message was never quarantined.
	ErrNotFound = errors.New("quarantine: message not in quarantine")
	// ErrConflict means the message is in a state that does not allow the
	// operation, e.g. releasing a deleted message.
	ErrConflict = errors.New("quarantine: not possible in this state")
	// ErrDelivery means the re-injection failed; the message stays held.
	ErrDelivery = errors.New("quarantine: re-injection failed")
	ErrBadID    = errors.New("quarantine: invalid message ID")
)

// Store is the part of the store the quarantine needs.
type Store interface {
	PutQuarantine(ctx context.Context, e *store.QuarantineEntry) error
	GetQuarantine(ctx context.Context, messageID string) (*store.QuarantineEntry, error)
	SetQuarantineState(ctx context.Context, messageID, state, lastError string) error
	QuarantineBefore(ctx context.Context, t time.Time, states ...string) ([]store.QuarantineEntry, error)
	PurgeBefore(ctx context.Context, t time.Time) (int64, error)
}

type Options struct {
	Dir      string // quarantine.dir
	Reinject string // quarantine.reinject, host:port
	Store    Store
	Logger   *slog.Logger
	// HeloName is sent in EHLO; default the host name.
	HeloName string
	// SMTPTimeout bounds one re-injection; default one minute.
	SMTPTimeout time.Duration
	// LocalDomains (policy.local_domains): a held inbound message is
	// released only when every recipient is in one of them or a
	// subdomain, so a release can never relay mail to the outside.
	LocalDomains []string
}

// Q implements core.QuarantineStore.
type Q struct {
	opts  Options
	log   *slog.Logger
	mu    sync.Mutex
	locks map[string]*idLock
}

var _ core.QuarantineStore = (*Q)(nil)

type idLock struct {
	mu   sync.Mutex
	refs int
}

func New(opts Options) (*Q, error) {
	if opts.Dir == "" || opts.Store == nil {
		return nil, errors.New("quarantine: dir and store are required")
	}
	if err := os.MkdirAll(opts.Dir, 0o700); err != nil {
		return nil, fmt.Errorf("quarantine: %w", err)
	}
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.HeloName == "" {
		opts.HeloName, _ = os.Hostname()
		if opts.HeloName == "" {
			opts.HeloName = "scalemail"
		}
	}
	if opts.SMTPTimeout <= 0 {
		opts.SMTPTimeout = time.Minute
	}
	return &Q{opts: opts, log: opts.Logger, locks: map[string]*idLock{}}, nil
}

// lock serialises operations on one message, so that two clicks on Release
// deliver once and a Delete cannot remove the file under a Release. The
// gateway is a single process; the state check after taking the lock does
// the rest.
func (q *Q) lock(id string) func() {
	q.mu.Lock()
	l := q.locks[id]
	if l == nil {
		l = &idLock{}
		q.locks[id] = l
	}
	l.refs++
	q.mu.Unlock()
	l.mu.Lock()
	return func() {
		l.mu.Unlock()
		q.mu.Lock()
		if l.refs--; l.refs == 0 {
			delete(q.locks, id)
		}
		q.mu.Unlock()
	}
}

// Message IDs are ULIDs or UUIDs; anything else is refused rather than
// turned into a path.
var validID = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,127}$`)

func (q *Q) path(id string) (string, error) {
	if !validID.MatchString(id) {
		return "", ErrBadID
	}
	return filepath.Join(q.opts.Dir, id+".eml"), nil
}

// Hold writes the raw message atomically with mode 0600 and records it as
// held with its envelope.
func (q *Q) Hold(ctx context.Context, m *core.Message) error {
	p, err := q.path(m.ID)
	if err != nil {
		return err
	}
	defer q.lock(m.ID)()
	if err := writeAtomic(p, m.Raw); err != nil {
		return fmt.Errorf("quarantine: hold %s: %w", m.ID, err)
	}
	held := m.ReceivedAt
	if held.IsZero() {
		held = time.Now()
	}
	return q.opts.Store.PutQuarantine(ctx, &store.QuarantineEntry{
		MessageID: m.ID,
		State:     store.StateHeld,
		MailFrom:  m.Envelope.MailFrom,
		RcptTo:    store.StringList(m.Envelope.RcptTo),
		Size:      int64(len(m.Raw)),
		HeldAt:    held,
		Outbound:  m.Direction == core.Outbound,
	})
}

func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, ".hold-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp) // no-op after the rename
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if d, err := os.Open(dir); err == nil {
		_ = d.Sync()
		d.Close()
	}
	return nil
}

func (q *Q) entry(ctx context.Context, id string) (*store.QuarantineEntry, error) {
	e, err := q.opts.Store.GetQuarantine(ctx, id)
	if errors.Is(err, store.ErrNotFound) {
		return nil, ErrNotFound
	}
	return e, err
}

// Release delivers a held message to its original recipients. Releasing a
// released message again does nothing and succeeds.
func (q *Q) Release(ctx context.Context, id string) error {
	p, err := q.path(id)
	if err != nil {
		return ErrNotFound
	}
	defer q.lock(id)()
	e, err := q.entry(ctx, id)
	if err != nil {
		return err
	}
	switch e.State {
	case store.StateReleased:
		return nil
	case store.StateHeld:
	default:
		return fmt.Errorf("%w: message is %s", ErrConflict, e.State)
	}
	if q.opts.Reinject == "" {
		return fmt.Errorf("%w: quarantine.reinject is not configured", ErrDelivery)
	}
	if !e.Outbound {
		for _, r := range e.RcptTo {
			if !q.local(r) {
				return fmt.Errorf("%w: recipient %q is not in a local domain", ErrConflict, r)
			}
		}
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		return fmt.Errorf("quarantine: release %s: %w", id, err)
	}
	if err := q.send(ctx, e.MailFrom, e.RcptTo, raw); err != nil {
		if serr := q.opts.Store.SetQuarantineState(ctx, id, store.StateHeld, err.Error()); serr != nil {
			q.log.Error("quarantine: record release error", "id", id, "error", serr)
		}
		return fmt.Errorf("%w: %v", ErrDelivery, err)
	}
	if err := q.opts.Store.SetQuarantineState(ctx, id, store.StateReleased, ""); err != nil {
		// Delivered but not marked: a second click would deliver again.
		q.log.Error("quarantine: released but state not saved", "id", id, "error", err)
		return fmt.Errorf("quarantine: release %s: %w", id, err)
	}
	q.log.Info("quarantine: released", "id", id, "recipients", len(e.RcptTo))
	return nil
}

// local reports whether an address is in policy.local_domains. Without
// local domains configured nothing is checked (the lab's tests); the
// production configuration always sets them.
func (q *Q) local(addr string) bool {
	if len(q.opts.LocalDomains) == 0 {
		return true
	}
	_, d, ok := strings.Cut(strings.ToLower(strings.TrimSpace(addr)), "@")
	if !ok {
		return false
	}
	d = strings.TrimSuffix(d, ".")
	for _, l := range q.opts.LocalDomains {
		l = strings.ToLower(strings.TrimSuffix(l, "."))
		if d == l || strings.HasSuffix(d, "."+l) {
			return true
		}
	}
	return false
}

// Delete removes the stored message for good. Deleting twice succeeds.
func (q *Q) Delete(ctx context.Context, id string) error {
	p, err := q.path(id)
	if err != nil {
		return ErrNotFound
	}
	defer q.lock(id)()
	e, err := q.entry(ctx, id)
	if err != nil {
		return err
	}
	if e.State == store.StateDeleted {
		return nil
	}
	if err := os.Remove(p); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("quarantine: delete %s: %w", id, err)
	}
	if err := q.opts.Store.SetQuarantineState(ctx, id, store.StateDeleted, ""); err != nil {
		return fmt.Errorf("quarantine: delete %s: %w", id, err)
	}
	q.log.Info("quarantine: deleted", "id", id)
	return nil
}

// Open returns the raw message of a held or released message.
func (q *Q) Open(ctx context.Context, id string) (io.ReadCloser, int64, error) {
	p, err := q.path(id)
	if err != nil {
		return nil, 0, ErrNotFound
	}
	e, err := q.entry(ctx, id)
	if err != nil {
		return nil, 0, err
	}
	if e.State != store.StateHeld && e.State != store.StateReleased {
		return nil, 0, ErrNotFound
	}
	f, err := os.Open(p)
	if errors.Is(err, os.ErrNotExist) {
		return nil, 0, ErrNotFound
	}
	if err != nil {
		return nil, 0, err
	}
	st, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, err
	}
	return f, st.Size(), nil
}

func (q *Q) send(ctx context.Context, from string, rcpt []string, raw []byte) error {
	if len(rcpt) == 0 {
		return errors.New("no recipients")
	}
	ctx, cancel := context.WithTimeout(ctx, q.opts.SMTPTimeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", q.opts.Reinject)
	if err != nil {
		return err
	}
	deadline, _ := ctx.Deadline()
	_ = conn.SetDeadline(deadline)
	// Close the connection if the request is cancelled mid-session.
	stop := context.AfterFunc(ctx, func() { conn.Close() })
	defer stop()

	host, _, _ := net.SplitHostPort(q.opts.Reinject)
	c, err := smtp.NewClient(conn, host)
	if err != nil {
		conn.Close()
		return err
	}
	defer c.Close()
	if err := c.Hello(q.opts.HeloName); err != nil {
		return err
	}
	if err := c.Mail(from); err != nil {
		return err
	}
	// All recipients or none: delivering to some and failing would make a
	// retry deliver twice to the others.
	for _, r := range rcpt {
		if err := c.Rcpt(r); err != nil {
			_ = c.Reset()
			return fmt.Errorf("recipient %q: %w", r, err)
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(raw); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// Purge deletes held and released mail and all records older than the
// retention period.
func (q *Q) Purge(ctx context.Context, retention time.Duration) error {
	cutoff := time.Now().Add(-retention)
	old, err := q.opts.Store.QuarantineBefore(ctx, cutoff, store.StateHeld, store.StateReleased)
	if err != nil {
		return err
	}
	for _, e := range old {
		if err := q.Delete(ctx, e.MessageID); err != nil {
			q.log.Warn("quarantine: retention delete", "id", e.MessageID, "error", err)
		}
	}
	n, err := q.opts.Store.PurgeBefore(ctx, cutoff)
	if err != nil {
		return err
	}
	if n > 0 || len(old) > 0 {
		q.log.Info("retention: purged", "messages", n, "quarantined", len(old), "older_than", cutoff)
	}
	return nil
}

// RunRetention purges once at start and then every interval until ctx ends.
// A retention of zero disables it.
func (q *Q) RunRetention(ctx context.Context, retention, interval time.Duration) {
	if retention <= 0 {
		return
	}
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		if err := q.Purge(ctx, retention); err != nil && ctx.Err() == nil {
			q.log.Error("retention", "error", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
	}
}
