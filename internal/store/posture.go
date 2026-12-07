package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
)

// PostureKeep is how long posture status changes, runs and received
// reports are kept; the retention job deletes older ones.
const PostureKeep = 90 * 24 * time.Hour

// PostureCheck is the latest result of one posture check of a domain.
// Data is the check as JSON (package posture); the columns repeat what
// queries need.
type PostureCheck struct {
	ID        uint      `gorm:"primaryKey;autoIncrement"`
	Domain    string    `gorm:"size:253;not null;uniqueIndex:idx_posture_check,priority:1"`
	Key       string    `gorm:"size:700;not null;uniqueIndex:idx_posture_check,priority:2"`
	Family    string    `gorm:"size:16;not null"`
	Status    string    `gorm:"size:8;not null"`
	Code      string    `gorm:"size:64;not null"`
	Data      string    `gorm:"type:text;not null"`
	Since     time.Time `gorm:"not null"` // when the status last changed
	CheckedAt time.Time `gorm:"not null"`
}

// PostureChange records a check whose status changed (From is "" for a
// check seen for the first time, To is "" for one that went away).
type PostureChange struct {
	ID     uint      `gorm:"primaryKey;autoIncrement"`
	Domain string    `gorm:"size:253;not null;index:idx_posture_change,priority:1"`
	At     time.Time `gorm:"not null;index:idx_posture_change,priority:2;index"`
	Key    string    `gorm:"size:700;not null"`
	Family string    `gorm:"size:16;not null"`
	From   string    `gorm:"column:from_status;size:8;not null"`
	To     string    `gorm:"column:to_status;size:8;not null"`
	Code   string    `gorm:"size:64;not null"`
}

// PostureRun is one run of the checks for a domain.
type PostureRun struct {
	ID         uint      `gorm:"primaryKey;autoIncrement"`
	Domain     string    `gorm:"size:253;not null;index:idx_posture_run,priority:1"`
	StartedAt  time.Time `gorm:"not null;index:idx_posture_run,priority:2;index"`
	DurationMs int64     `gorm:"not null"`
	Status     string    `gorm:"size:8;not null"`
	// Statuses is a JSON object of check key to status.
	Statuses string `gorm:"type:text;not null"`
	Manual   bool   `gorm:"not null;default:false"`
}

// PostureChecks returns the latest checks of a domain, or of every domain
// for "".
func (s *DB) PostureChecks(ctx context.Context, domain string) ([]PostureCheck, error) {
	q := s.db.WithContext(ctx).Order("domain, family, key")
	if domain != "" {
		q = q.Where("domain = ?", domain)
	}
	var out []PostureCheck
	if err := q.Find(&out).Error; err != nil {
		return nil, fmt.Errorf("store: posture checks: %w", err)
	}
	return out, nil
}

// SavePostureRun stores a run's checks as the latest state of its domain,
// records status changes and removes checks the run no longer produced.
// It returns the changes.
func (s *DB) SavePostureRun(ctx context.Context, run *PostureRun, checks []PostureCheck) ([]PostureChange, error) {
	t := dbTime(run.StartedAt)
	run.StartedAt = t
	var changes []PostureChange
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var old []PostureCheck
		if err := tx.Where("domain = ?", run.Domain).Find(&old).Error; err != nil {
			return err
		}
		byKey := make(map[string]*PostureCheck, len(old))
		for i := range old {
			byKey[old[i].Key] = &old[i]
		}
		seen := map[string]bool{}
		for _, c := range checks {
			if seen[c.Key] {
				continue
			}
			seen[c.Key] = true
			c.Domain, c.CheckedAt = run.Domain, t
			if o, ok := byKey[c.Key]; ok {
				c.ID, c.Since = o.ID, o.Since
				if o.Status != c.Status {
					c.Since = t
					changes = append(changes, PostureChange{Domain: run.Domain, At: t, Key: c.Key, Family: c.Family, From: o.Status, To: c.Status, Code: c.Code})
				}
				if err := tx.Save(&c).Error; err != nil {
					return err
				}
				continue
			}
			c.ID, c.Since = 0, t
			changes = append(changes, PostureChange{Domain: run.Domain, At: t, Key: c.Key, Family: c.Family, To: c.Status, Code: c.Code})
			if err := tx.Create(&c).Error; err != nil {
				return err
			}
		}
		for _, o := range old {
			if !seen[o.Key] {
				changes = append(changes, PostureChange{Domain: run.Domain, At: t, Key: o.Key, Family: o.Family, From: o.Status, Code: o.Code})
				if err := tx.Delete(&PostureCheck{}, o.ID).Error; err != nil {
					return err
				}
			}
		}
		if len(changes) > 0 {
			if err := tx.Create(&changes).Error; err != nil {
				return err
			}
		}
		return tx.Create(run).Error
	})
	if err != nil {
		return nil, fmt.Errorf("store: posture run: %w", err)
	}
	return changes, nil
}

// PostureChanges lists a domain's status changes since t, newest first.
func (s *DB) PostureChanges(ctx context.Context, domain string, since time.Time, limit int) ([]PostureChange, error) {
	var out []PostureChange
	err := s.db.WithContext(ctx).Where("domain = ? AND at >= ?", domain, dbTime(since)).
		Order("at DESC, id DESC").Limit(limit).Find(&out).Error
	if err != nil {
		return nil, fmt.Errorf("store: posture changes: %w", err)
	}
	return out, nil
}

// LastPostureRuns returns the newest run of every domain.
func (s *DB) LastPostureRuns(ctx context.Context) (map[string]PostureRun, error) {
	var rows []PostureRun
	sub := s.db.Model(&PostureRun{}).Select("domain, MAX(started_at) AS started_at").Group("domain")
	err := s.db.WithContext(ctx).Table("posture_runs AS r").
		Select("r.id, r.domain, r.started_at, r.duration_ms, r.status, r.manual").
		Joins("JOIN (?) AS m ON m.domain = r.domain AND m.started_at = r.started_at", sub).
		Scan(&rows).Error
	if err != nil {
		return nil, fmt.Errorf("store: posture runs: %w", err)
	}
	out := make(map[string]PostureRun, len(rows))
	for _, r := range rows {
		out[r.Domain] = r
	}
	return out, nil
}

// PostureRuns lists a domain's runs since t (without the statuses), oldest
// first, for the timeline.
func (s *DB) PostureRuns(ctx context.Context, domain string, since time.Time, limit int) ([]PostureRun, error) {
	var out []PostureRun
	err := s.db.WithContext(ctx).Select("id, domain, started_at, duration_ms, status, manual").
		Where("domain = ? AND started_at >= ?", domain, dbTime(since)).
		Order("started_at DESC").Limit(limit).Find(&out).Error
	if err != nil {
		return nil, fmt.Errorf("store: posture runs: %w", err)
	}
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out, nil
}

// purgePosture deletes posture history and reports older than PostureKeep.
func purgePosture(tx *gorm.DB) error {
	cut := now().Add(-PostureKeep)
	for _, q := range []struct {
		model any
		where string
	}{
		{&PostureChange{}, "at < ?"},
		{&PostureRun{}, "started_at < ?"},
	} {
		if err := tx.Where(q.where, cut).Delete(q.model).Error; err != nil {
			return err
		}
	}
	old := tx.Model(&DMARCReport{}).Select("id").Where("received_at < ?", cut)
	if err := tx.Where("report_id IN (?)", old).Delete(&DMARCRecord{}).Error; err != nil {
		return err
	}
	if err := tx.Where("received_at < ?", cut).Delete(&DMARCReport{}).Error; err != nil {
		return err
	}
	oldT := tx.Model(&TLSReport{}).Select("id").Where("received_at < ?", cut)
	if err := tx.Where("report_id IN (?)", oldT).Delete(&TLSReportFailure{}).Error; err != nil {
		return err
	}
	if err := tx.Where("report_id IN (?)", oldT).Delete(&TLSReportPolicy{}).Error; err != nil {
		return err
	}
	return tx.Where("received_at < ?", cut).Delete(&TLSReport{}).Error
}

// ErrDuplicate is returned when a report with the same reporter and ID is
// already stored.
var ErrDuplicate = errors.New("store: duplicate report")
