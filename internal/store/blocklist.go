package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
)

// ErrFull is returned when adding entries would exceed the blocklist limit.
var ErrFull = errors.New("store: the blocklist is full")

// BlocklistEntry is one blocked sender address or domain. Values are
// validated and normalised by package blocklist before they get here.
type BlocklistEntry struct {
	ID        uint       `gorm:"primaryKey;autoIncrement"`
	Kind      string     `gorm:"not null;uniqueIndex:idx_blocklist_value,priority:1"` // address or domain
	Value     string     `gorm:"not null;uniqueIndex:idx_blocklist_value,priority:2"` // lower case, ASCII domain
	Action    string     `gorm:"not null"`                                            // reject or quarantine
	Note      string     `gorm:"not null;default:''"`
	Source    string     `gorm:"not null;default:'console'"` // console or config
	ExpiresAt *time.Time `gorm:"index"`
	CreatedBy string     `gorm:"not null;default:''"`
	CreatedAt time.Time  `gorm:"not null"`
	UpdatedAt time.Time  `gorm:"not null"`
	Hits      int64      `gorm:"not null;default:0"`
	LastHitAt *time.Time
	// Version goes up with every change of the entry (not with hits), so
	// that a cheap sum tells another gateway instance to reload.
	Version int64 `gorm:"not null;default:1"`
}

type BlocklistFilter struct {
	Query  string // substring of the value or the note, any case
	Kind   string
	Action string
	State  string // active or expired
	Source string
	Cursor string // ID of the last entry of the previous page
	Limit  int
}

type BlocklistPage struct {
	Items      []BlocklistEntry
	Total      int64 // entries matching the filter, all pages
	NextCursor string
}

// ListBlocklist pages through the entries, newest first.
func (s *DB) ListBlocklist(ctx context.Context, f BlocklistFilter) (BlocklistPage, error) {
	if f.Limit <= 0 || f.Limit > 500 {
		f.Limit = 100
	}
	q := s.db.WithContext(ctx).Model(&BlocklistEntry{})
	if f.Query != "" {
		like := "%" + escapeLike(strings.ToLower(f.Query)) + "%"
		q = q.Where("(LOWER(value) LIKE ? ESCAPE '\\' OR LOWER(note) LIKE ? ESCAPE '\\')", like, like)
	}
	if f.Kind != "" {
		q = q.Where("kind = ?", f.Kind)
	}
	if f.Action != "" {
		q = q.Where("action = ?", f.Action)
	}
	if f.Source != "" {
		q = q.Where("source = ?", f.Source)
	}
	switch f.State {
	case "active":
		q = q.Where("(expires_at IS NULL OR expires_at > ?)", now())
	case "expired":
		q = q.Where("expires_at <= ?", now())
	}
	var page BlocklistPage
	if err := q.Session(&gorm.Session{}).Count(&page.Total).Error; err != nil {
		return BlocklistPage{}, fmt.Errorf("store: blocklist: %w", err)
	}
	if f.Cursor != "" {
		id, err := strconv.ParseUint(f.Cursor, 10, 64)
		if err != nil {
			return BlocklistPage{}, ErrBadCursor
		}
		q = q.Where("id < ?", id)
	}
	var items []BlocklistEntry
	if err := q.Order("id DESC").Limit(f.Limit + 1).Find(&items).Error; err != nil {
		return BlocklistPage{}, fmt.Errorf("store: blocklist: %w", err)
	}
	if len(items) > f.Limit {
		items = items[:f.Limit]
		page.NextCursor = strconv.FormatUint(uint64(items[len(items)-1].ID), 10)
	}
	page.Items = items
	return page, nil
}

// AllBlocklist returns every entry, expired ones included.
func (s *DB) AllBlocklist(ctx context.Context) ([]BlocklistEntry, error) {
	var out []BlocklistEntry
	if err := s.db.WithContext(ctx).Order("id").Find(&out).Error; err != nil {
		return nil, fmt.Errorf("store: blocklist: %w", err)
	}
	return out, nil
}

// BlocklistFingerprint changes whenever an entry is added, changed or
// deleted, but not when hits are counted.
func (s *DB) BlocklistFingerprint(ctx context.Context) (string, error) {
	var r struct {
		N, MaxID, Versions int64
	}
	err := s.db.WithContext(ctx).Model(&BlocklistEntry{}).
		Select("COUNT(*) AS n, COALESCE(MAX(id), 0) AS max_id, COALESCE(SUM(version), 0) AS versions").
		Scan(&r).Error
	if err != nil {
		return "", fmt.Errorf("store: blocklist: %w", err)
	}
	return fmt.Sprintf("%d/%d/%d", r.N, r.MaxID, r.Versions), nil
}

// GetBlocklist returns one entry.
func (s *DB) GetBlocklist(ctx context.Context, id uint) (*BlocklistEntry, error) {
	var e BlocklistEntry
	err := s.db.WithContext(ctx).Where("id = ?", id).Take(&e).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: blocklist: %w", err)
	}
	return &e, nil
}

// FindBlocklist returns the entries with these values of kind; the map is
// keyed by value.
func (s *DB) FindBlocklist(ctx context.Context, kind string, values []string) (map[string]BlocklistEntry, error) {
	out := map[string]BlocklistEntry{}
	for len(values) > 0 {
		n := min(len(values), 500)
		var found []BlocklistEntry
		if err := s.db.WithContext(ctx).Where("kind = ? AND value IN ?", kind, values[:n]).Find(&found).Error; err != nil {
			return nil, fmt.Errorf("store: blocklist: %w", err)
		}
		for _, e := range found {
			out[e.Value] = e
		}
		values = values[n:]
	}
	return out, nil
}

// CreateBlocklist adds entries in one transaction, refusing them all with
// ErrFull when the list would have more than max entries, or ErrExists when
// one of them is already listed.
func (s *DB) CreateBlocklist(ctx context.Context, entries []BlocklistEntry, max int) error {
	if len(entries) == 0 {
		return nil
	}
	t := now()
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var n int64
		if err := tx.Model(&BlocklistEntry{}).Count(&n).Error; err != nil {
			return err
		}
		if int(n)+len(entries) > max {
			return ErrFull
		}
		for i := range entries {
			e := &entries[i]
			e.ID, e.CreatedAt, e.UpdatedAt, e.Version, e.Hits, e.LastHitAt = 0, t, t, 1, 0, nil
			e.Note = clean(e.Note, maxShort)
			e.CreatedBy = clean(e.CreatedBy, maxShort)
			if e.ExpiresAt != nil {
				x := dbTime(*e.ExpiresAt)
				e.ExpiresAt = &x
			}
		}
		return tx.Create(&entries).Error
	})
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return ErrExists
	}
	if errors.Is(err, ErrFull) {
		return ErrFull
	}
	if err != nil {
		return fmt.Errorf("store: blocklist: %w", err)
	}
	return nil
}

// UpdateBlocklist loads the entry, lets fn change it and saves it.
func (s *DB) UpdateBlocklist(ctx context.Context, id uint, fn func(*BlocklistEntry) error) (*BlocklistEntry, error) {
	var out BlocklistEntry
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var e BlocklistEntry
		err := tx.Where("id = ?", id).Take(&e).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := fn(&e); err != nil {
			return err
		}
		e.Note = clean(e.Note, maxShort)
		if e.ExpiresAt != nil {
			x := dbTime(*e.ExpiresAt)
			e.ExpiresAt = &x
		}
		e.UpdatedAt = now()
		e.Version++
		if err := tx.Select("action", "note", "expires_at", "updated_at", "version").Updates(&e).Error; err != nil {
			return err
		}
		out = e
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// DeleteBlocklist removes the entry and returns what it was. check may
// refuse the deletion.
func (s *DB) DeleteBlocklist(ctx context.Context, id uint, check func(*BlocklistEntry) error) (*BlocklistEntry, error) {
	var out BlocklistEntry
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		err := tx.Where("id = ?", id).Take(&out).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if check != nil {
			if err := check(&out); err != nil {
				return err
			}
		}
		return tx.Delete(&BlocklistEntry{}, out.ID).Error
	})
	if err != nil {
		return nil, err
	}
	return &out, nil
}

// BlocklistHit is what to add to one entry's counters.
type BlocklistHit struct {
	Count int64
	Last  time.Time
}

// AddBlocklistHits adds counted hits in one transaction. Entries deleted in
// the meantime are skipped. Neither updated_at nor version change.
func (s *DB) AddBlocklistHits(ctx context.Context, hits map[uint]BlocklistHit) error {
	if len(hits) == 0 {
		return nil
	}
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		for id, h := range hits {
			err := tx.Model(&BlocklistEntry{}).Where("id = ?", id).UpdateColumns(map[string]any{
				"hits":        gorm.Expr("hits + ?", h.Count),
				"last_hit_at": dbTime(h.Last),
			}).Error
			if err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("store: blocklist hits: %w", err)
	}
	return nil
}

// SyncBlocklistConfig makes the entries of source config match entries:
// new ones are added, changed ones updated, those no longer in the file
// deleted. An entry the console added with the same value becomes the
// configuration file's (it keeps its hits). It reports how many rows
// changed.
func (s *DB) SyncBlocklistConfig(ctx context.Context, entries []BlocklistEntry, source string) (int, error) {
	changed := 0
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var existing []BlocklistEntry
		if err := tx.Find(&existing).Error; err != nil {
			return err
		}
		byKey := map[string]BlocklistEntry{}
		for _, e := range existing {
			byKey[e.Kind+"\x00"+e.Value] = e
		}
		keep := map[uint]bool{}
		t := now()
		for _, in := range entries {
			var exp *time.Time
			if in.ExpiresAt != nil {
				x := dbTime(*in.ExpiresAt)
				exp = &x
			}
			note := clean(in.Note, maxShort)
			cur, ok := byKey[in.Kind+"\x00"+in.Value]
			if !ok {
				e := BlocklistEntry{Kind: in.Kind, Value: in.Value, Action: in.Action, Note: note, Source: source,
					ExpiresAt: exp, CreatedBy: in.CreatedBy, CreatedAt: t, UpdatedAt: t, Version: 1}
				if err := tx.Create(&e).Error; err != nil {
					return err
				}
				keep[e.ID] = true
				byKey[e.Kind+"\x00"+e.Value] = e
				changed++
				continue
			}
			keep[cur.ID] = true
			if cur.Source == source && cur.Action == in.Action && cur.Note == note && sameTime(cur.ExpiresAt, exp) {
				continue
			}
			err := tx.Model(&BlocklistEntry{}).Where("id = ?", cur.ID).UpdateColumns(map[string]any{
				"action": in.Action, "note": note, "source": source, "expires_at": exp,
				"updated_at": t, "version": gorm.Expr("version + 1"),
			}).Error
			if err != nil {
				return err
			}
			changed++
		}
		for _, e := range existing {
			if e.Source == source && !keep[e.ID] {
				if err := tx.Delete(&BlocklistEntry{}, e.ID).Error; err != nil {
					return err
				}
				changed++
			}
		}
		return nil
	})
	if err != nil {
		return 0, fmt.Errorf("store: blocklist config: %w", err)
	}
	return changed, nil
}

func sameTime(a, b *time.Time) bool {
	if a == nil || b == nil {
		return a == b
	}
	return a.Equal(*b)
}
