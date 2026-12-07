package store

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"
)

// Queries over a closed window [from, to) for the written digest of the
// dashboard (GET /api/stats/summary), which compares a window with the one
// before it.

// WindowCounts are the messages received in a window.
type WindowCounts struct {
	Total         int64
	ByDisposition map[string]int64
}

func (s *DB) CountsBetween(ctx context.Context, from, to time.Time) (WindowCounts, error) {
	out := WindowCounts{ByDisposition: map[string]int64{}}
	var rows []groupCount
	if err := s.db.WithContext(ctx).Model(&Message{}).Select("disposition AS name, COUNT(*) AS count").
		Where("received_at >= ? AND received_at < ?", dbTime(from), dbTime(to)).
		Group("disposition").Scan(&rows).Error; err != nil {
		return out, fmt.Errorf("store: counts: %w", err)
	}
	for _, r := range rows {
		out.ByDisposition[r.Name] = r.Count
		out.Total += r.Count
	}
	return out, nil
}

// RuleCountsBetween is how often each rule fired in the window, by rule ID
// over all plugins, most frequent first.
func (s *DB) RuleCountsBetween(ctx context.Context, from, to time.Time) ([]RuleCount, error) {
	var out []RuleCount
	if err := s.db.WithContext(ctx).Model(&Finding{}).Select("rule_id, COUNT(*) AS count").
		Where("received_at >= ? AND received_at < ?", dbTime(from), dbTime(to)).
		Group("rule_id").Order("count DESC").Order("rule_id").Scan(&out).Error; err != nil {
		return nil, fmt.Errorf("store: rule counts: %w", err)
	}
	return out, nil
}

// HeldCount is the number of messages held in quarantine now.
func (s *DB) HeldCount(ctx context.Context) (int64, error) {
	var n int64
	if err := s.db.WithContext(ctx).Model(&QuarantineEntry{}).Where("state = ?", StateHeld).Count(&n).Error; err != nil {
		return 0, fmt.Errorf("store: held: %w", err)
	}
	return n, nil
}

// DomainCount is a sender domain and how many messages came from it.
type DomainCount struct {
	Domain string
	Count  int64
}

// SenderDomains counts the domains of the envelope senders of the messages
// in the window that got one of the dispositions, most frequent first. The
// domain is the text after the last @, lower-cased and not validated:
// it is sender-controlled.
func (s *DB) SenderDomains(ctx context.Context, from, to time.Time, dispositions []string) ([]DomainCount, error) {
	// Splitting an address has no portable SQL; one narrow column comes to Go.
	var senders []string
	if err := s.db.WithContext(ctx).Model(&Message{}).
		Where("received_at >= ? AND received_at < ? AND disposition IN ?", dbTime(from), dbTime(to), dispositions).
		Pluck("mail_from", &senders).Error; err != nil {
		return nil, fmt.Errorf("store: sender domains: %w", err)
	}
	counts := map[string]int64{}
	var order []string
	for _, a := range senders {
		i := strings.LastIndexByte(a, '@')
		if i < 0 || i == len(a)-1 {
			continue
		}
		d := strings.ToLower(strings.TrimSuffix(a[i+1:], ">"))
		if counts[d] == 0 {
			order = append(order, d)
		}
		counts[d]++
	}
	out := make([]DomainCount, 0, len(order))
	for _, d := range order {
		out = append(out, DomainCount{Domain: d, Count: counts[d]})
	}
	slices.SortFunc(out, func(a, b DomainCount) int {
		if c := cmp.Compare(b.Count, a.Count); c != 0 {
			return c
		}
		return strings.Compare(a.Domain, b.Domain)
	})
	return out, nil
}
