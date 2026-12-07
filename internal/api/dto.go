package api

import (
	"time"

	"scalemail/internal/store"
)

// JSON shapes of api/openapi.yaml. Required fields have no omitempty.

type messageSummary struct {
	ID            string    `json:"id"`
	QueueID       string    `json:"queue_id,omitempty"`
	ReceivedAt    time.Time `json:"received_at"`
	Direction     string    `json:"direction"`
	ClientIP      string    `json:"client_ip,omitempty"`
	MailFrom      string    `json:"mail_from"`
	HeaderFrom    string    `json:"header_from,omitempty"`
	RcptTo        []string  `json:"rcpt_to"`
	Subject       string    `json:"subject"`
	Size          int64     `json:"size"`
	Score         int       `json:"score"`
	Disposition   string    `json:"disposition"`
	Reason        string    `json:"reason,omitempty"`
	State         string    `json:"state"`
	FindingsCount int       `json:"findings_count"`
	TopSeverity   string    `json:"top_severity,omitempty"`
	// Monitored: policy.mode monitor; the disposition was not carried out.
	Monitored bool `json:"monitored,omitempty"`
	Trap      bool `json:"trap,omitempty"`
	Archived  bool `json:"archived,omitempty"`
}

type envelope struct {
	ClientIP       string   `json:"client_ip,omitempty"`
	ClientHostname string   `json:"client_hostname,omitempty"`
	Helo           string   `json:"helo,omitempty"`
	MailFrom       string   `json:"mail_from"`
	RcptTo         []string `json:"rcpt_to"`
	TLS            bool     `json:"tls"`
	TLSVersion     string   `json:"tls_version,omitempty"`
	TLSCipher      string   `json:"tls_cipher,omitempty"`
	AuthUser       string   `json:"auth_user,omitempty"`
}

type finding struct {
	RuleID      string   `json:"rule_id"`
	Plugin      string   `json:"plugin"`
	Severity    string   `json:"severity"`
	Score       int      `json:"score"`
	Title       string   `json:"title"`
	Evidence    string   `json:"evidence,omitempty"`
	ArtifactIDs []string `json:"artifact_ids,omitempty"`
	Action      string   `json:"action,omitempty"`
}

type artifact struct {
	ID         string            `json:"id"`
	Type       string            `json:"type"`
	Value      string            `json:"value"`
	Normalized string            `json:"normalized,omitempty"`
	Source     string            `json:"source,omitempty"`
	Location   string            `json:"location,omitempty"`
	Attrs      map[string]string `json:"attrs,omitempty"`
}

type pluginRun struct {
	Plugin     string             `json:"plugin"`
	Phase      string             `json:"phase"`
	DurationMs float64            `json:"duration_ms"`
	Skipped    string             `json:"skipped,omitempty"`
	Error      string             `json:"error,omitempty"`
	Findings   int                `json:"findings"`
	Score      int                `json:"score"`
	Metrics    map[string]float64 `json:"metrics,omitempty"`
}

type messageDetail struct {
	messageSummary
	Envelope    envelope          `json:"envelope"`
	Findings    []finding         `json:"findings"`
	Artifacts   []artifact        `json:"artifacts"`
	Runs        []pluginRun       `json:"runs"`
	Annotations map[string]string `json:"annotations"`
	Headers     []store.Header    `json:"headers"`
	BodyText    string            `json:"body_text"`
}

type messagePage struct {
	Items      []messageSummary `json:"items"`
	NextCursor string           `json:"next_cursor,omitempty"`
}

type series struct {
	T      time.Time        `json:"t"`
	Counts map[string]int64 `json:"counts"`
}

type ruleCount struct {
	RuleID string `json:"rule_id"`
	Count  int64  `json:"count"`
}

type overview struct {
	Total          int64            `json:"total"`
	ByDisposition  map[string]int64 `json:"by_disposition"`
	ByDirection    map[string]int64 `json:"by_direction"`
	QuarantineHeld int64            `json:"quarantine_held"`
	LLMCalls       int64            `json:"llm_calls"`
	LLMCostUSD     float64          `json:"llm_cost_usd"`
	LatencyP50     float64          `json:"latency_ms_p50"`
	LatencyP95     float64          `json:"latency_ms_p95"`
	Series         []series         `json:"series"`
	TopRules       []ruleCount      `json:"top_rules"`
}

type pluginStats struct {
	Plugin     string             `json:"plugin"`
	Phase      string             `json:"phase"`
	Type       string             `json:"type"`
	Enabled    bool               `json:"enabled"`
	Version    string             `json:"version,omitempty"`
	Healthy    *bool              `json:"healthy,omitempty"`
	Runs       int64              `json:"runs"`
	Skipped    int64              `json:"skipped"`
	Errors     int64              `json:"errors"`
	Findings   int64              `json:"findings"`
	ScoreTotal int64              `json:"score_total"`
	P50        float64            `json:"duration_ms_p50"`
	P95        float64            `json:"duration_ms_p95"`
	MetricsSum map[string]float64 `json:"metrics_sum"`
}

type rule struct {
	ID              string     `json:"id"`
	Plugin          string     `json:"plugin"`
	Description     string     `json:"description,omitempty"`
	DefaultSeverity string     `json:"default_severity,omitempty"`
	Count           int64      `json:"count"`
	LastSeen        *time.Time `json:"last_seen,omitempty"`
}

type feed struct {
	Name        string     `json:"name"`
	URL         string     `json:"url,omitempty"`
	Indicators  int        `json:"indicators"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
	LastError   string     `json:"last_error,omitempty"`
	Matches     int        `json:"matches"`
}

type thresholds struct {
	Tag        int `json:"tag"`
	Quarantine int `json:"quarantine"`
	Reject     int `json:"reject"`
}

type policyPlugin struct {
	Name          string  `json:"name"`
	Type          string  `json:"type"`
	Phase         string  `json:"phase"`
	Enabled       bool    `json:"enabled"`
	TimeoutMs     float64 `json:"timeout_ms"`
	OnError       string  `json:"on_error"`
	When          string  `json:"when,omitempty"`
	AllowBlocking bool    `json:"allow_blocking"`
	MaxScore      int     `json:"max_score"`
}

type policyView struct {
	Mode         string         `json:"mode"`
	Thresholds   thresholds     `json:"thresholds"`
	LocalDomains []string       `json:"local_domains"`
	Plugins      []policyPlugin `json:"plugins"`
}

type items[T any] struct {
	Items []T `json:"items"`
}

func toSummary(m *store.Message) messageSummary {
	rcpt := []string(m.RcptTo)
	if rcpt == nil {
		rcpt = []string{}
	}
	state := m.State
	if state == "" {
		state = store.StateNone
	}
	return messageSummary{
		ID: m.ID, QueueID: m.QueueID, ReceivedAt: m.ReceivedAt, Direction: m.Direction,
		ClientIP: m.ClientIP, MailFrom: m.MailFrom, HeaderFrom: m.HeaderFrom, RcptTo: rcpt,
		Subject: m.Subject, Size: m.Size, Score: m.Score, Disposition: m.Disposition, Reason: m.Reason,
		State: state, FindingsCount: m.FindingsCount, TopSeverity: m.TopSeverity,
		Monitored: m.Monitored, Trap: m.Trap, Archived: m.ArchivePath != "",
	}
}

func toDetail(m *store.Message) messageDetail {
	d := messageDetail{
		messageSummary: toSummary(m),
		Envelope: envelope{
			ClientIP: m.ClientIP, ClientHostname: m.ClientHostname, Helo: m.Helo, MailFrom: m.MailFrom,
			TLS: m.TLS, TLSVersion: m.TLSVersion, TLSCipher: m.TLSCipher, AuthUser: m.AuthUser,
		},
		Findings:    make([]finding, 0, len(m.Findings)),
		Artifacts:   make([]artifact, 0, len(m.Artifacts)),
		Runs:        make([]pluginRun, 0, len(m.Runs)),
		Annotations: m.Annotations,
		Headers:     m.Headers,
		BodyText:    m.BodyText,
	}
	d.Envelope.RcptTo = d.RcptTo
	if d.Annotations == nil {
		d.Annotations = map[string]string{}
	}
	if d.Headers == nil {
		d.Headers = []store.Header{}
	}
	for _, f := range m.Findings {
		d.Findings = append(d.Findings, finding{
			RuleID: f.RuleID, Plugin: f.Plugin, Severity: f.Severity, Score: f.Score, Title: f.Title,
			Evidence: f.Evidence, ArtifactIDs: f.ArtifactIDs, Action: f.Action,
		})
	}
	for _, a := range m.Artifacts {
		d.Artifacts = append(d.Artifacts, artifact{
			ID: a.ArtifactID, Type: a.Type, Value: a.Value, Normalized: a.Normalized,
			Source: a.Source, Location: a.Location, Attrs: a.Attrs,
		})
	}
	for _, r := range m.Runs {
		pr := pluginRun{
			Plugin: r.Plugin, Phase: r.Phase, DurationMs: r.DurationMs, Skipped: r.Skipped,
			Error: r.Error, Findings: r.Findings, Score: r.Score,
		}
		if len(r.Metrics) > 0 {
			pr.Metrics = make(map[string]float64, len(r.Metrics))
			for _, mt := range r.Metrics {
				pr.Metrics[mt.Name] = mt.Value
			}
		}
		d.Runs = append(d.Runs, pr)
	}
	return d
}
