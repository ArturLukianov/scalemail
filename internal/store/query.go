package store

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"slices"
	"strconv"
	"strings"
	"time"

	"gorm.io/gorm"
)

var ErrBadCursor = errors.New("store: invalid cursor")

// Filter selects messages for the list. Empty fields do not filter.
type Filter struct {
	Disposition string
	Direction   string
	State       string // none, held, released or deleted
	Rule        string
	Query       string // substring of sender, recipient or subject
	MinScore    *int
	Trap        bool // only mail to trap addresses
	Limit       int
	Cursor      string
}

type Page struct {
	Items      []Message
	NextCursor string // empty on the last page
}

func (s *DB) ListMessages(ctx context.Context, f Filter) (Page, error) {
	if f.Limit <= 0 {
		f.Limit = 50
	}
	q := s.withState(s.db.WithContext(ctx))
	if f.Disposition != "" {
		q = q.Where("messages.disposition = ?", f.Disposition)
	}
	if f.Direction != "" {
		q = q.Where("messages.direction = ?", f.Direction)
	}
	switch f.State {
	case "":
	case StateNone:
		q = q.Where("q.state IS NULL")
	default:
		q = q.Where("q.state = ?", f.State)
	}
	if f.Rule != "" {
		q = q.Where("EXISTS (SELECT 1 FROM findings f WHERE f.message_id = messages.id AND f.rule_id = ?)", f.Rule)
	}
	if f.Query != "" {
		// LOWER on both sides so that each database folds case its own way
		// consistently.
		pat := "%" + escapeLike(f.Query) + "%"
		q = q.Where(
			"LOWER(messages.mail_from) LIKE LOWER(?) ESCAPE '\\' OR LOWER(messages.header_from) LIKE LOWER(?) ESCAPE '\\' OR "+
				"LOWER(messages.rcpt_to) LIKE LOWER(?) ESCAPE '\\' OR LOWER(messages.subject) LIKE LOWER(?) ESCAPE '\\'",
			pat, pat, pat, pat)
	}
	if f.MinScore != nil {
		q = q.Where("messages.score >= ?", *f.MinScore)
	}
	if f.Trap {
		q = q.Where("messages.trap = ?", true)
	}
	if f.Cursor != "" {
		t, id, err := decodeCursor(f.Cursor)
		if err != nil {
			return Page{}, err
		}
		q = q.Where("messages.received_at < ? OR (messages.received_at = ? AND messages.id < ?)", t, t, id)
	}
	var items []Message
	err := q.Order("messages.received_at DESC").Order("messages.id DESC").Limit(f.Limit + 1).Find(&items).Error
	if err != nil {
		return Page{}, fmt.Errorf("store: list: %w", err)
	}
	var p Page
	if len(items) > f.Limit {
		items = items[:f.Limit]
		last := items[len(items)-1]
		p.NextCursor = encodeCursor(last.ReceivedAt, last.ID)
	}
	p.Items = items
	return p, nil
}

func escapeLike(s string) string {
	return strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`).Replace(s)
}

func encodeCursor(t time.Time, id string) string {
	return base64.RawURLEncoding.EncodeToString([]byte(strconv.FormatInt(t.UnixMicro(), 10) + ":" + id))
}

func decodeCursor(c string) (time.Time, string, error) {
	raw, err := base64.RawURLEncoding.DecodeString(c)
	if err != nil {
		return time.Time{}, "", ErrBadCursor
	}
	ts, id, ok := strings.Cut(string(raw), ":")
	if !ok || id == "" {
		return time.Time{}, "", ErrBadCursor
	}
	us, err := strconv.ParseInt(ts, 10, 64)
	if err != nil {
		return time.Time{}, "", ErrBadCursor
	}
	return time.UnixMicro(us).UTC(), id, nil
}

// Dispositions lists every disposition so that series buckets carry zeros.
var Dispositions = []string{"accept", "tag", "quarantine", "reject", "tempfail"}

type Overview struct {
	Total          int64
	ByDisposition  map[string]int64
	ByDirection    map[string]int64
	QuarantineHeld int64
	LLMCalls       int64
	LLMCostUSD     float64
	LatencyP50     float64
	LatencyP95     float64
	Series         []Bucket
	TopRules       []RuleCount
}

type Bucket struct {
	T      time.Time
	Counts map[string]int64
}

type RuleCount struct {
	RuleID   string
	Plugin   string
	Count    int64
	LastSeen time.Time
}

type groupCount struct {
	Name  string
	Count int64
}

func (s *DB) Overview(ctx context.Context, since time.Time, bucket time.Duration) (*Overview, error) {
	since = dbTime(since)
	db := s.db.WithContext(ctx)
	o := &Overview{ByDisposition: map[string]int64{}, ByDirection: map[string]int64{}}

	// Time buckets and percentiles have no portable SQL, so the rows of the
	// window come to Go. Three narrow columns per message.
	var rows []struct {
		ReceivedAt   time.Time
		Disposition  string
		ProcessingMs float64
	}
	if err := db.Model(&Message{}).Select("received_at, disposition, processing_ms").
		Where("received_at >= ?", since).Find(&rows).Error; err != nil {
		return nil, fmt.Errorf("store: overview: %w", err)
	}

	start := since.Truncate(bucket)
	end := now()
	n := int(end.Sub(start)/bucket) + 1
	o.Series = make([]Bucket, n)
	for i := range o.Series {
		counts := make(map[string]int64, len(Dispositions))
		for _, d := range Dispositions {
			counts[d] = 0
		}
		o.Series[i] = Bucket{T: start.Add(time.Duration(i) * bucket), Counts: counts}
	}
	lat := make([]float64, 0, len(rows))
	for _, r := range rows {
		o.Total++
		o.ByDisposition[r.Disposition]++
		lat = append(lat, r.ProcessingMs)
		if i := int(r.ReceivedAt.Sub(start) / bucket); i >= 0 && i < n {
			o.Series[i].Counts[r.Disposition]++
		}
	}
	o.LatencyP50, o.LatencyP95 = percentile(lat, 50), percentile(lat, 95)

	var dirs []groupCount
	if err := db.Model(&Message{}).Select("direction AS name, COUNT(*) AS count").
		Where("received_at >= ?", since).Group("direction").Scan(&dirs).Error; err != nil {
		return nil, fmt.Errorf("store: overview: %w", err)
	}
	for _, d := range dirs {
		o.ByDirection[d.Name] = d.Count
	}

	if err := db.Model(&QuarantineEntry{}).Where("state = ?", StateHeld).Count(&o.QuarantineHeld).Error; err != nil {
		return nil, fmt.Errorf("store: overview: %w", err)
	}

	// An LLM call is a run that reported tokens_in and was not served from
	// the plugin's cache.
	if err := db.Table("run_metrics AS rm").Joins("JOIN plugin_runs r ON r.id = rm.run_id").
		Where("rm.name = ? AND r.received_at >= ?", "tokens_in", since).
		Where("NOT EXISTS (SELECT 1 FROM run_metrics c WHERE c.run_id = rm.run_id AND c.name = ? AND c.value > 0)", "cache_hit").
		Count(&o.LLMCalls).Error; err != nil {
		return nil, fmt.Errorf("store: overview: %w", err)
	}
	var cost struct{ Sum float64 }
	if err := db.Table("run_metrics AS rm").Joins("JOIN plugin_runs r ON r.id = rm.run_id").
		Select("COALESCE(SUM(rm.value), 0) AS sum").
		Where("rm.name = ? AND r.received_at >= ?", "cost_usd", since).
		Scan(&cost).Error; err != nil {
		return nil, fmt.Errorf("store: overview: %w", err)
	}
	o.LLMCostUSD = cost.Sum

	top, err := s.ruleCounts(db, since, 10)
	if err != nil {
		return nil, err
	}
	o.TopRules = top
	return o, nil
}

// RuleCounts returns how often each rule fired since t, by rule and plugin,
// most frequent first.
func (s *DB) RuleCounts(ctx context.Context, since time.Time) ([]RuleCount, error) {
	out, err := s.ruleCounts(s.db.WithContext(ctx), dbTime(since), 0)
	if err != nil {
		return nil, err
	}
	// MAX over a time column comes back as text from SQLite, so the last
	// sighting is looked up per rule; there are few rules.
	for i := range out {
		var f Finding
		err := s.db.WithContext(ctx).Select("received_at").
			Where("rule_id = ? AND plugin = ?", out[i].RuleID, out[i].Plugin).
			Order("received_at DESC").Take(&f).Error
		if err != nil && !errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, fmt.Errorf("store: rules: %w", err)
		}
		out[i].LastSeen = f.ReceivedAt
	}
	return out, nil
}

func (s *DB) ruleCounts(db *gorm.DB, since time.Time, limit int) ([]RuleCount, error) {
	q := db.Model(&Finding{}).Select("rule_id, plugin, COUNT(*) AS count").
		Where("received_at >= ?", since).Group("rule_id, plugin").
		Order("count DESC").Order("rule_id")
	if limit > 0 {
		q = q.Limit(limit)
	}
	var out []RuleCount
	if err := q.Scan(&out).Error; err != nil {
		return nil, fmt.Errorf("store: rules: %w", err)
	}
	return out, nil
}

type PluginAgg struct {
	Runs       int64
	Skipped    int64
	Errors     int64
	Findings   int64
	ScoreTotal int64
	P50, P95   float64
	MetricsSum map[string]float64
}

// PluginError is one distinct error text of a plugin with how often and
// when it last happened.
type PluginError struct {
	Error     string
	Count     int
	LastSeen  time.Time
	MessageID string // the latest message it happened on
}

// PluginErrors groups the failed runs of one plugin since t by error text,
// latest first. It reads at most the 1000 latest failed runs.
func (s *DB) PluginErrors(ctx context.Context, plugin string, since time.Time, limit int) ([]PluginError, error) {
	var runs []PluginRun
	err := s.db.WithContext(ctx).Select("message_id", "received_at", "error").
		Where("plugin = ? AND received_at >= ? AND error <> ''", plugin, dbTime(since)).
		Order("received_at DESC").Limit(1000).Find(&runs).Error
	if err != nil {
		return nil, fmt.Errorf("store: plugin errors: %w", err)
	}
	out := []PluginError{}
	at := map[string]int{}
	for _, r := range runs {
		i, ok := at[r.Error]
		if !ok {
			if len(out) >= limit {
				continue
			}
			at[r.Error] = len(out)
			out = append(out, PluginError{Error: r.Error, Count: 1, LastSeen: r.ReceivedAt, MessageID: r.MessageID})
			continue
		}
		out[i].Count++
	}
	return out, nil
}

// PluginStats aggregates the runs since t by configured plugin name.
func (s *DB) PluginStats(ctx context.Context, since time.Time) (map[string]*PluginAgg, error) {
	since = dbTime(since)
	db := s.db.WithContext(ctx)
	out := map[string]*PluginAgg{}
	get := func(p string) *PluginAgg {
		if out[p] == nil {
			out[p] = &PluginAgg{MetricsSum: map[string]float64{}}
		}
		return out[p]
	}

	var counts []struct {
		Plugin     string
		Runs       int64
		Skipped    int64
		Errors     int64
		Findings   int64
		ScoreTotal int64
	}
	err := db.Model(&PluginRun{}).Select(
		"plugin, "+
			"SUM(CASE WHEN skipped = '' THEN 1 ELSE 0 END) AS runs, "+
			"SUM(CASE WHEN skipped <> '' THEN 1 ELSE 0 END) AS skipped, "+
			"SUM(CASE WHEN error <> '' THEN 1 ELSE 0 END) AS errors, "+
			"COALESCE(SUM(findings), 0) AS findings, "+
			"COALESCE(SUM(score), 0) AS score_total").
		Where("received_at >= ?", since).Group("plugin").Scan(&counts).Error
	if err != nil {
		return nil, fmt.Errorf("store: plugin stats: %w", err)
	}
	for _, c := range counts {
		a := get(c.Plugin)
		a.Runs, a.Skipped, a.Errors, a.Findings, a.ScoreTotal = c.Runs, c.Skipped, c.Errors, c.Findings, c.ScoreTotal
	}

	var durs []struct {
		Plugin     string
		DurationMs float64
	}
	if err := db.Model(&PluginRun{}).Select("plugin, duration_ms").
		Where("received_at >= ? AND skipped = ''", since).Find(&durs).Error; err != nil {
		return nil, fmt.Errorf("store: plugin stats: %w", err)
	}
	byPlugin := map[string][]float64{}
	for _, d := range durs {
		byPlugin[d.Plugin] = append(byPlugin[d.Plugin], d.DurationMs)
	}
	for p, ds := range byPlugin {
		a := get(p)
		a.P50, a.P95 = percentile(ds, 50), percentile(ds, 95)
	}

	var sums []struct {
		Plugin string
		Name   string
		Sum    float64
	}
	if err := db.Table("run_metrics AS rm").Joins("JOIN plugin_runs r ON r.id = rm.run_id").
		Select("r.plugin AS plugin, rm.name AS name, SUM(rm.value) AS sum").
		Where("r.received_at >= ?", since).Group("r.plugin, rm.name").Scan(&sums).Error; err != nil {
		return nil, fmt.Errorf("store: plugin stats: %w", err)
	}
	for _, m := range sums {
		get(m.Plugin).MetricsSum[m.Name] = m.Sum
	}
	return out, nil
}

// percentile uses the nearest-rank method. It sorts xs.
func percentile(xs []float64, p float64) float64 {
	if len(xs) == 0 {
		return 0
	}
	slices.Sort(xs)
	rank := int(math.Ceil(p / 100 * float64(len(xs))))
	return xs[max(rank-1, 0)]
}
