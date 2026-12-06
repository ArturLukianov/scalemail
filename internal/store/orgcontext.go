package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
)

// Kinds of company context versions.
const (
	OrgContextEdited = "edited" // a value stored from the console
	OrgContextReset  = "reset"  // back to the configuration file's value
)

// orgContextHistory is how many versions are kept, the one in force
// included.
const orgContextHistory = 20

// OrgContextVersion is one change of the company context. The newest row
// says what is in force: an edited value, or a reset to the configuration
// file. The rows before it are the history.
type OrgContextVersion struct {
	ID        uint      `gorm:"primaryKey;autoIncrement"`
	CreatedAt time.Time `gorm:"not null"`
	Kind      string    `gorm:"not null"`
	Data      string    `gorm:"type:text;not null;default:''"` // JSON of core.OrgContext, empty for a reset
	Summary   string    `gorm:"not null;default:''"`           // what changed, for people
}

// LoadOrgContext returns the edited value in force; ok is false when the
// configuration file's value applies.
func (s *DB) LoadOrgContext(ctx context.Context) ([]byte, time.Time, bool, error) {
	var v OrgContextVersion
	err := s.db.WithContext(ctx).Order("id DESC").Take(&v).Error
	if errors.Is(err, gorm.ErrRecordNotFound) {
		return nil, time.Time{}, false, nil
	}
	if err != nil {
		return nil, time.Time{}, false, fmt.Errorf("store: company context: %w", err)
	}
	if v.Kind != OrgContextEdited {
		return nil, time.Time{}, false, nil
	}
	return []byte(v.Data), v.CreatedAt, true, nil
}

func (s *DB) SaveOrgContext(ctx context.Context, data []byte, summary string) (time.Time, error) {
	return s.addOrgContext(ctx, OrgContextVersion{Kind: OrgContextEdited, Data: string(data), Summary: summary})
}

func (s *DB) ResetOrgContext(ctx context.Context, summary string) (time.Time, error) {
	return s.addOrgContext(ctx, OrgContextVersion{Kind: OrgContextReset, Summary: summary})
}

func (s *DB) addOrgContext(ctx context.Context, v OrgContextVersion) (time.Time, error) {
	v.CreatedAt = now()
	v.Summary = clean(v.Summary, maxValue)
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		if err := tx.Create(&v).Error; err != nil {
			return err
		}
		// Keep the newest versions only.
		keep := tx.Model(&OrgContextVersion{}).Select("id").Order("id DESC").Limit(orgContextHistory)
		return tx.Where("id NOT IN (?)", keep).Delete(&OrgContextVersion{}).Error
	})
	if err != nil {
		return time.Time{}, fmt.Errorf("store: company context: %w", err)
	}
	return v.CreatedAt, nil
}

// OrgContextHistory lists the kept versions, newest first.
func (s *DB) OrgContextHistory(ctx context.Context) ([]OrgContextVersion, error) {
	var out []OrgContextVersion
	if err := s.db.WithContext(ctx).Order("id DESC").Find(&out).Error; err != nil {
		return nil, fmt.Errorf("store: company context: %w", err)
	}
	return out, nil
}
