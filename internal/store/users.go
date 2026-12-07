package store

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"time"

	"gorm.io/gorm"
	"gorm.io/gorm/clause"
)

var (
	ErrExists    = errors.New("store: already exists")
	ErrLastAdmin = errors.New("store: the last enabled administrator cannot be removed, disabled or demoted")
)

// AdminRole is the role value the last-administrator rule protects; it
// matches auth.RoleAdmin (store does not import auth).
const AdminRole = "admin"

// User is an account of the web console.
type User struct {
	ID           uint      `gorm:"primaryKey;autoIncrement"`
	Name         string    `gorm:"not null;uniqueIndex"` // lower case
	Role         string    `gorm:"not null"`
	PasswordHash string    `gorm:"not null"`
	Disabled     bool      `gorm:"not null;default:false"`
	CreatedAt    time.Time `gorm:"not null"`
	UpdatedAt    time.Time `gorm:"not null"`
	LastLoginAt  *time.Time
}

// Session is a signed-in browser. Only the SHA-256 of the session ID is
// stored, so a copy of the database does not give working cookies.
type Session struct {
	IDHash     string    `gorm:"primaryKey"` // hex SHA-256 of the cookie value
	UserID     uint      `gorm:"not null;index"`
	CreatedAt  time.Time `gorm:"not null"`
	LastSeenAt time.Time `gorm:"not null"`
	ExpiresAt  time.Time `gorm:"not null;index"` // absolute end of life
}

// AuditEntry is one security-relevant action.
type AuditEntry struct {
	ID       uint      `gorm:"primaryKey;autoIncrement"`
	Time     time.Time `gorm:"not null;index"`
	UserName string    `gorm:"not null;default:'';index"`
	Action   string    `gorm:"not null;index"`
	Target   string    `gorm:"not null;default:''"`
	Result   string    `gorm:"not null"`
	ClientIP string    `gorm:"not null;default:''"`
	Detail   string    `gorm:"not null;default:''"`
}

func (s *DB) isPostgres() bool { return s.db.Dialector.Name() == "postgres" }

// adminLock serialises changes that could leave no administrator. SQLite
// has a single connection and a single writer, so only PostgreSQL needs the
// row locks.
func (s *DB) adminLock(tx *gorm.DB) *gorm.DB {
	if s.isPostgres() {
		return tx.Clauses(clause.Locking{Strength: "UPDATE"})
	}
	return tx
}

func countAdmins(tx *gorm.DB) (int64, error) {
	var n int64
	err := tx.Model(&User{}).Where("role = ? AND disabled = ?", AdminRole, false).Count(&n).Error
	return n, err
}

func (s *DB) CreateUser(ctx context.Context, u *User) error {
	t := now()
	u.CreatedAt, u.UpdatedAt = t, t
	err := s.db.WithContext(ctx).Create(u).Error
	if errors.Is(err, gorm.ErrDuplicatedKey) {
		return ErrExists
	}
	if err != nil {
		return fmt.Errorf("store: create user: %w", err)
	}
	return nil
}

func (s *DB) userWhere(ctx context.Context, query string, arg any) (*User, error) {
	var u User
	err := s.db.WithContext(ctx).Where(query, arg).Take(&u).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, ErrNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("store: user: %w", err)
	}
	return &u, nil
}

func (s *DB) GetUserByName(ctx context.Context, name string) (*User, error) {
	return s.userWhere(ctx, "name = ?", name)
}

func (s *DB) GetUser(ctx context.Context, id uint) (*User, error) {
	return s.userWhere(ctx, "id = ?", id)
}

func (s *DB) ListUsers(ctx context.Context) ([]User, error) {
	var out []User
	if err := s.db.WithContext(ctx).Order("name").Find(&out).Error; err != nil {
		return nil, fmt.Errorf("store: users: %w", err)
	}
	return out, nil
}

func (s *DB) CountUsers(ctx context.Context) (int64, error) {
	var n int64
	err := s.db.WithContext(ctx).Model(&User{}).Count(&n).Error
	return n, err
}

// UpdateUser loads the user named name, lets fn change it and saves it, in
// one transaction that refuses to leave no enabled administrator when there
// was one. With dropSessions the user's sessions are deleted in the same
// transaction.
func (s *DB) UpdateUser(ctx context.Context, name string, dropSessions bool, fn func(*User) error) (*User, error) {
	var out User
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var admins []User
		if err := s.adminLock(tx).Where("role = ? AND disabled = ?", AdminRole, false).Find(&admins).Error; err != nil {
			return err
		}
		var u User
		err := s.adminLock(tx).Where("name = ?", name).Take(&u).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return err
		}
		if err := fn(&u); err != nil {
			return err
		}
		u.UpdatedAt = now()
		if err := tx.Save(&u).Error; err != nil {
			return err
		}
		if n, err := countAdmins(tx); err != nil {
			return err
		} else if n == 0 && len(admins) > 0 {
			return ErrLastAdmin
		}
		if dropSessions {
			if err := tx.Where("user_id = ?", u.ID).Delete(&Session{}).Error; err != nil {
				return err
			}
		}
		out = u
		return nil
	})
	if err != nil {
		// Errors of fn and the sentinels above go back as they are.
		return nil, err
	}
	return &out, nil
}

// DeleteUser removes the user named name and their sessions, unless they are
// the last enabled administrator.
func (s *DB) DeleteUser(ctx context.Context, name string) error {
	return s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var admins []User
		if err := s.adminLock(tx).Where("role = ? AND disabled = ?", AdminRole, false).Find(&admins).Error; err != nil {
			return fmt.Errorf("store: delete user: %w", err)
		}
		var u User
		err := tx.Where("name = ?", name).Take(&u).Error
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return ErrNotFound
		}
		if err != nil {
			return fmt.Errorf("store: delete user: %w", err)
		}
		if u.Role == AdminRole && !u.Disabled && len(admins) <= 1 {
			return ErrLastAdmin
		}
		if err := tx.Where("user_id = ?", u.ID).Delete(&Session{}).Error; err != nil {
			return fmt.Errorf("store: delete user: %w", err)
		}
		if err := tx.Delete(&u).Error; err != nil {
			return fmt.Errorf("store: delete user: %w", err)
		}
		return nil
	})
}

func (s *DB) SetLastLogin(ctx context.Context, id uint, t time.Time) error {
	t = dbTime(t)
	return s.db.WithContext(ctx).Model(&User{}).Where("id = ?", id).Update("last_login_at", t).Error
}

func (s *DB) SetPasswordHash(ctx context.Context, id uint, hash string) error {
	return s.db.WithContext(ctx).Model(&User{}).Where("id = ?", id).
		Updates(map[string]any{"password_hash": hash, "updated_at": now()}).Error
}

func (s *DB) CreateSession(ctx context.Context, se *Session) error {
	se.CreatedAt, se.LastSeenAt, se.ExpiresAt = dbTime(se.CreatedAt), dbTime(se.LastSeenAt), dbTime(se.ExpiresAt)
	if err := s.db.WithContext(ctx).Create(se).Error; err != nil {
		return fmt.Errorf("store: create session: %w", err)
	}
	return nil
}

// GetSession returns the session with this ID hash and its user.
func (s *DB) GetSession(ctx context.Context, idHash string) (*Session, *User, error) {
	var se Session
	err := s.db.WithContext(ctx).Where("id_hash = ?", idHash).Take(&se).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, nil, ErrNotFound
	}
	if err != nil {
		return nil, nil, fmt.Errorf("store: session: %w", err)
	}
	u, err := s.GetUser(ctx, se.UserID)
	if err != nil {
		return nil, nil, err
	}
	return &se, u, nil
}

func (s *DB) TouchSession(ctx context.Context, idHash string, t time.Time) error {
	return s.db.WithContext(ctx).Model(&Session{}).Where("id_hash = ?", idHash).Update("last_seen_at", dbTime(t)).Error
}

func (s *DB) DeleteSession(ctx context.Context, idHash string) error {
	return s.db.WithContext(ctx).Where("id_hash = ?", idHash).Delete(&Session{}).Error
}

func (s *DB) DeleteUserSessions(ctx context.Context, userID uint) error {
	return s.db.WithContext(ctx).Where("user_id = ?", userID).Delete(&Session{}).Error
}

// PurgeSessions deletes sessions past their absolute end or idle since
// before idleBefore.
func (s *DB) PurgeSessions(ctx context.Context, t, idleBefore time.Time) (int64, error) {
	res := s.db.WithContext(ctx).Where("expires_at <= ? OR last_seen_at < ?", dbTime(t), dbTime(idleBefore)).Delete(&Session{})
	return res.RowsAffected, res.Error
}

// AddAudit stores e and, every so often, drops the oldest entries beyond
// keep (0 keeps everything).
func (s *DB) AddAudit(ctx context.Context, e *AuditEntry, keep int) error {
	if e.Time.IsZero() {
		e.Time = now()
	}
	e.Time = dbTime(e.Time)
	e.UserName = clean(e.UserName, maxShort)
	e.Target = clean(e.Target, maxShort)
	e.Detail = clean(e.Detail, maxShort)
	if err := s.db.WithContext(ctx).Create(e).Error; err != nil {
		return fmt.Errorf("store: audit: %w", err)
	}
	if keep > 0 && e.ID%100 == 0 && e.ID > uint(keep) {
		if err := s.db.WithContext(ctx).Where("id <= ?", e.ID-uint(keep)).Delete(&AuditEntry{}).Error; err != nil {
			return fmt.Errorf("store: audit retention: %w", err)
		}
	}
	return nil
}

type AuditFilter struct {
	Action string
	User   string
	Cursor string // ID of the last entry of the previous page
	Limit  int
}

type AuditPage struct {
	Items      []AuditEntry
	NextCursor string
}

// ListAudit pages through the audit log, newest first.
func (s *DB) ListAudit(ctx context.Context, f AuditFilter) (AuditPage, error) {
	if f.Limit <= 0 || f.Limit > 200 {
		f.Limit = 50
	}
	q := s.db.WithContext(ctx).Model(&AuditEntry{})
	if f.Action != "" {
		q = q.Where("action = ?", f.Action)
	}
	if f.User != "" {
		q = q.Where("user_name = ?", f.User)
	}
	if f.Cursor != "" {
		id, err := strconv.ParseUint(f.Cursor, 10, 64)
		if err != nil {
			return AuditPage{}, ErrBadCursor
		}
		q = q.Where("id < ?", id)
	}
	var items []AuditEntry
	if err := q.Order("id DESC").Limit(f.Limit + 1).Find(&items).Error; err != nil {
		return AuditPage{}, fmt.Errorf("store: audit: %w", err)
	}
	var page AuditPage
	if len(items) > f.Limit {
		items = items[:f.Limit]
		page.NextCursor = strconv.FormatUint(uint64(items[len(items)-1].ID), 10)
	}
	page.Items = items
	return page, nil
}
