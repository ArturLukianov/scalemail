package store

import (
	"context"
	"fmt"
	"time"
)

// ExportRow is one message for the evaluation export (eval/collect): the
// verdict, its rules and the envelope, never the body or the headers.
type ExportRow struct {
	ID            string
	ReceivedAt    time.Time
	Direction     string
	ClientIP      string
	Helo          string
	MailFrom      string
	HeaderFrom    string
	RcptTo        []string
	Subject       string
	Size          int64
	Score         int
	Disposition   string
	Reason        string
	FindingsCount int
	Monitored     bool
	Trap          bool
	ArchivePath   string
	Rules         []ExportRule
}

type ExportRule struct {
	ID    string `json:"id"`
	Score int    `json:"score"`
}

// Export calls fn for every message received in [from, to), oldest first,
// reading in batches so the whole period never sits in memory.
func (s *DB) Export(ctx context.Context, from, to time.Time, fn func(ExportRow) error) error {
	const batch = 500
	var afterT time.Time
	afterID := ""
	for {
		var ms []Message
		q := s.db.WithContext(ctx).
			Select("id, received_at, direction, client_ip, helo, mail_from, header_from, rcpt_to, subject, size, score, disposition, reason, findings_count, monitored, trap, archive_path").
			Where("received_at >= ? AND received_at < ?", dbTime(from), dbTime(to))
		if afterID != "" {
			q = q.Where("received_at > ? OR (received_at = ? AND id > ?)", afterT, afterT, afterID)
		}
		if err := q.Order("received_at").Order("id").Limit(batch).Find(&ms).Error; err != nil {
			return fmt.Errorf("store: export: %w", err)
		}
		if len(ms) == 0 {
			return nil
		}
		ids := make([]string, len(ms))
		for i, m := range ms {
			ids[i] = m.ID
		}
		var fs []Finding
		if err := s.db.WithContext(ctx).Select("message_id, seq, rule_id, score").
			Where("message_id IN ?", ids).Order("message_id").Order("seq").Find(&fs).Error; err != nil {
			return fmt.Errorf("store: export findings: %w", err)
		}
		rules := map[string][]ExportRule{}
		for _, f := range fs {
			rules[f.MessageID] = append(rules[f.MessageID], ExportRule{ID: f.RuleID, Score: f.Score})
		}
		for _, m := range ms {
			err := fn(ExportRow{
				ID: m.ID, ReceivedAt: m.ReceivedAt, Direction: m.Direction, ClientIP: m.ClientIP, Helo: m.Helo, MailFrom: m.MailFrom, HeaderFrom: m.HeaderFrom,
				RcptTo: m.RcptTo, Subject: m.Subject, Size: m.Size, Score: m.Score, Disposition: m.Disposition,
				Reason: m.Reason, FindingsCount: m.FindingsCount, Monitored: m.Monitored, Trap: m.Trap,
				ArchivePath: m.ArchivePath, Rules: rules[m.ID],
			})
			if err != nil {
				return err
			}
		}
		last := ms[len(ms)-1]
		afterT, afterID = last.ReceivedAt, last.ID
		if len(ms) < batch {
			return nil
		}
	}
}
