package store

import (
	"context"
	"fmt"
	"time"

	"gorm.io/gorm"
)

// campaignArtifactTypes are the artifacts campaign clustering reads. Text
// artifacts (up to 256 KiB each) are never loaded.
var campaignArtifactTypes = []string{"url", "domain", "qr", "attachment"}

// CampaignMessages returns the messages of the window [from, to) that the
// written digest clusters into campaigns: every message that was tagged,
// quarantined or rejected, and accepted ones with a scoring finding. Newest
// first, at most limit; the second result is true when there were more.
//
// Only the columns clustering needs are read: envelope, From, subject,
// verdict, annotations, findings without their titles, and URL, domain, QR
// and attachment artifacts. No bodies, no headers, no text artifacts.
func (s *DB) CampaignMessages(ctx context.Context, from, to time.Time, limit int) ([]Message, bool, error) {
	if limit <= 0 {
		limit = 2000
	}
	var out []Message
	err := s.withState(s.db.WithContext(ctx)).
		Select("messages.id, messages.received_at, messages.direction, messages.mail_from, messages.rcpt_to, "+
			"messages.header_from, messages.subject, messages.score, messages.disposition, messages.annotations, "+
			"messages.queue_id, messages.client_ip, messages.size, messages.reason, messages.findings_count, "+
			"messages.top_severity, COALESCE(q.state, ?) AS state", StateNone).
		Where("messages.received_at >= ? AND messages.received_at < ?", dbTime(from), dbTime(to)).
		Where("(messages.disposition IN ? OR (messages.findings_count > 0 AND messages.score > 0))",
			[]string{"tag", "quarantine", "reject"}).
		Preload("Findings", func(db *gorm.DB) *gorm.DB {
			return db.Select("id, message_id, seq, rule_id, plugin, score, evidence").Order("seq")
		}).
		Preload("Artifacts", func(db *gorm.DB) *gorm.DB {
			return db.Select("id, message_id, seq, type, value, normalized, location, attrs").
				Where("type IN ?", campaignArtifactTypes).Order("seq")
		}).
		Order("messages.received_at DESC").Order("messages.id DESC").
		Limit(limit + 1).Find(&out).Error
	if err != nil {
		return nil, false, fmt.Errorf("store: campaign messages: %w", err)
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	return out, more, nil
}
