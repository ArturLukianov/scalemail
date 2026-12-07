// Package store keeps every processed message with its findings, artifacts
// and plugin runs, and the state of quarantined mail, in SQLite or
// PostgreSQL through GORM.
//
// Queries are written so that the same code runs on both databases; what has
// no portable SQL form (percentiles, time buckets) is computed in Go.
package store

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"time"

	"github.com/glebarez/sqlite"
	"gorm.io/driver/postgres"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"

	"scalemail/internal/core"
)

var ErrNotFound = errors.New("store: not found")

// Store is what the API and the quarantine need from the database.
type Store interface {
	core.Recorder

	ListMessages(ctx context.Context, f Filter) (Page, error)
	// GetMessage returns the message with findings, artifacts and runs.
	GetMessage(ctx context.Context, id string) (*Message, error)

	Overview(ctx context.Context, since time.Time, bucket time.Duration) (*Overview, error)
	PluginStats(ctx context.Context, since time.Time) (map[string]*PluginAgg, error)
	PluginErrors(ctx context.Context, plugin string, since time.Time, limit int) ([]PluginError, error)
	RuleCounts(ctx context.Context, since time.Time) ([]RuleCount, error)

	PutQuarantine(ctx context.Context, e *QuarantineEntry) error
	GetQuarantine(ctx context.Context, messageID string) (*QuarantineEntry, error)
	SetQuarantineState(ctx context.Context, messageID, state, lastError string) error
	// QuarantineBefore lists entries in one of the states held before t.
	QuarantineBefore(ctx context.Context, t time.Time, states ...string) ([]QuarantineEntry, error)
	// PurgeBefore deletes messages received before t with everything that
	// belongs to them, and quarantine entries that are no longer held.
	PurgeBefore(ctx context.Context, t time.Time) (int64, error)

	Close() error
}

// DB implements Store.
type DB struct {
	db *gorm.DB
}

var _ Store = (*DB)(nil)

// Open connects to the database and migrates the schema. driver is "sqlite"
// or "postgres", as in config.Database.
func Open(ctx context.Context, driver, dsn string, log *slog.Logger) (*DB, error) {
	var dial gorm.Dialector
	switch driver {
	case "sqlite":
		dial = sqlite.Open(sqliteDSN(dsn))
	case "postgres":
		dial = postgres.Open(dsn)
	default:
		return nil, fmt.Errorf("store: unknown driver %q", driver)
	}
	if log == nil {
		log = slog.Default()
	}
	db, err := gorm.Open(dial, &gorm.Config{
		Logger: logger.NewSlogLogger(log, logger.Config{
			SlowThreshold:             500 * time.Millisecond,
			LogLevel:                  logger.Warn,
			IgnoreRecordNotFoundError: true,
			// Query parameters carry message content.
			ParameterizedQueries: true,
		}),
		NowFunc:         func() time.Time { return now() },
		CreateBatchSize: 200,
		TranslateError:  true,
	})
	if err != nil {
		return nil, fmt.Errorf("store: open %s: %w", driver, err)
	}
	if driver == "sqlite" {
		sqlDB, err := db.DB()
		if err != nil {
			return nil, err
		}
		// SQLite allows one writer; one connection avoids "database is
		// locked" between our own goroutines.
		sqlDB.SetMaxOpenConns(1)
	}
	s := &DB{db: db}
	if err := s.migrate(ctx); err != nil {
		_ = s.Close()
		return nil, err
	}
	return s, nil
}

func sqliteDSN(dsn string) string {
	if strings.Contains(dsn, "_pragma=") {
		return dsn
	}
	sep := "?"
	if strings.Contains(dsn, "?") {
		sep = "&"
	}
	return dsn + sep + "_pragma=foreign_keys(1)&_pragma=journal_mode(WAL)&_pragma=busy_timeout(5000)"
}

func (s *DB) migrate(ctx context.Context) error {
	err := s.db.WithContext(ctx).AutoMigrate(
		&Message{}, &Finding{}, &Artifact{}, &PluginRun{}, &RunMetric{}, &QuarantineEntry{}, &OrgContextVersion{},
		&User{}, &Session{}, &AuditEntry{}, &BlocklistEntry{},
		&PostureCheck{}, &PostureChange{}, &PostureRun{},
		&DMARCReport{}, &DMARCRecord{}, &TLSReport{}, &TLSReportPolicy{}, &TLSReportFailure{},
	)
	if err != nil {
		return fmt.Errorf("store: migrate: %w", err)
	}
	return nil
}

func (s *DB) Close() error {
	sqlDB, err := s.db.DB()
	if err != nil {
		return err
	}
	return sqlDB.Close()
}

// now is the clock, truncated to what PostgreSQL keeps so that a value read
// back compares equal to the one written (the paging cursor relies on it).
var now = func() time.Time { return dbTime(time.Now()) }

func dbTime(t time.Time) time.Time { return t.UTC().Truncate(time.Microsecond) }

// Record stores one processed message. Recording the same message ID again
// replaces the earlier record.
func (s *DB) Record(ctx context.Context, r *core.Result) error {
	if r == nil || r.Message == nil || r.Message.ID == "" {
		return errors.New("store: record: message without ID")
	}
	m := fromResult(r)
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := deleteMessages(tx, tx.Model(&Message{}).Select("id").Where("id = ?", m.ID)); err != nil {
			return err
		}
		return tx.Create(m).Error
	})
	if err != nil {
		return fmt.Errorf("store: record %s: %w", m.ID, err)
	}
	return nil
}

// deleteMessages removes the messages whose IDs the subquery selects, and
// their children. Children are deleted explicitly rather than by cascade so
// that it does not matter whether SQLite enforces foreign keys.
func deleteMessages(tx *gorm.DB, ids *gorm.DB) error {
	runIDs := tx.Model(&PluginRun{}).Select("id").Where("message_id IN (?)", ids)
	steps := []struct {
		model any
		col   string
		sub   *gorm.DB
	}{
		{&RunMetric{}, "run_id", runIDs},
		{&PluginRun{}, "message_id", ids},
		{&Finding{}, "message_id", ids},
		{&Artifact{}, "message_id", ids},
	}
	for _, st := range steps {
		if err := tx.Where(st.col+" IN (?)", st.sub).Delete(st.model).Error; err != nil {
			return err
		}
	}
	return tx.Where("id IN (?)", ids).Delete(&Message{}).Error
}

func (s *DB) PurgeBefore(ctx context.Context, t time.Time) (int64, error) {
	var n int64
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		ids := tx.Model(&Message{}).Select("id").Where("received_at < ?", dbTime(t))
		if err := tx.Model(&Message{}).Where("received_at < ?", dbTime(t)).Count(&n).Error; err != nil {
			return err
		}
		if err := deleteMessages(tx, ids); err != nil {
			return err
		}
		// Blocklist entries that expired before t: they have not matched
		// since, and the list shows them as expired until now.
		if err := tx.Where("expires_at < ?", dbTime(t)).Delete(&BlocklistEntry{}).Error; err != nil {
			return err
		}
		// Posture history and reports have their own, longer keep.
		if err := purgePosture(tx); err != nil {
			return err
		}
		return tx.Where("held_at < ? AND state <> ?", dbTime(t), StateHeld).Delete(&QuarantineEntry{}).Error
	})
	if err != nil {
		return 0, fmt.Errorf("store: purge: %w", err)
	}
	return n, nil
}

func (s *DB) GetMessage(ctx context.Context, id string) (*Message, error) {
	var m Message
	err := s.withState(s.db.WithContext(ctx)).
		Preload("Findings", func(db *gorm.DB) *gorm.DB { return db.Order("seq") }).
		Preload("Artifacts", func(db *gorm.DB) *gorm.DB { return db.Order("seq") }).
		Preload("Runs", func(db *gorm.DB) *gorm.DB { return db.Order("seq") }).
		Preload("Runs.Metrics", func(db *gorm.DB) *gorm.DB { return db.Order("id") }).
		Where("messages.id = ?", id).
		Take(&m).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: get %s: %w", id, err)
	}
	return &m, nil
}

// withState selects messages together with their quarantine state.
func (s *DB) withState(db *gorm.DB) *gorm.DB {
	return db.Model(&Message{}).
		Select("messages.*, COALESCE(q.state, ?) AS state", StateNone).
		Joins("LEFT JOIN quarantine_entries q ON q.message_id = messages.id")
}

func (s *DB) PutQuarantine(ctx context.Context, e *QuarantineEntry) error {
	e.HeldAt = dbTime(e.HeldAt)
	e.UpdatedAt = now()
	e.MailFrom = clean(e.MailFrom, maxShort)
	err := s.db.WithContext(ctx).Save(e).Error
	if err != nil {
		return fmt.Errorf("store: quarantine %s: %w", e.MessageID, err)
	}
	return nil
}

func (s *DB) GetQuarantine(ctx context.Context, id string) (*QuarantineEntry, error) {
	var e QuarantineEntry
	err := s.db.WithContext(ctx).Where("message_id = ?", id).Take(&e).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: quarantine %s: %w", id, err)
	}
	return &e, nil
}

func (s *DB) SetQuarantineState(ctx context.Context, id, state, lastError string) error {
	res := s.db.WithContext(ctx).Model(&QuarantineEntry{}).Where("message_id = ?", id).
		Updates(map[string]any{"state": state, "last_error": clean(lastError, maxShort), "updated_at": now()})
	if res.Error != nil {
		return fmt.Errorf("store: quarantine %s: %w", id, res.Error)
	}
	if res.RowsAffected == 0 {
		return ErrNotFound
	}
	return nil
}

func (s *DB) QuarantineBefore(ctx context.Context, t time.Time, states ...string) ([]QuarantineEntry, error) {
	var out []QuarantineEntry
	err := s.db.WithContext(ctx).Where("held_at < ? AND state IN ?", dbTime(t), states).
		Order("held_at").Find(&out).Error
	if err != nil {
		return nil, fmt.Errorf("store: quarantine: %w", err)
	}
	return out, nil
}
