package store

import (
	"database/sql/driver"
	"errors"
	"strings"
	"time"
)

// Quarantine states as the API shows them. A message without a quarantine
// entry is in state "none".
const (
	StateNone     = "none"
	StateHeld     = "held"
	StateReleased = "released"
	StateDeleted  = "deleted"
)

// Message is one processed mail. List filters run on this table only, so the
// values they need (findings count, top severity) are copied onto it.
type Message struct {
	// The list is paged by (received_at, id), newest first.
	ID         string    `gorm:"primaryKey;index:idx_messages_page,priority:2"`
	QueueID    string    `gorm:"not null;default:''"`
	ReceivedAt time.Time `gorm:"not null;index:idx_messages_page,priority:1"`

	Direction      string     `gorm:"not null;index"`
	ClientIP       string     `gorm:"not null;default:''"`
	ClientHostname string     `gorm:"not null;default:''"`
	Helo           string     `gorm:"not null;default:''"`
	MailFrom       string     `gorm:"not null;default:''"`
	RcptTo         StringList `gorm:"type:text;not null"`
	TLS            bool       `gorm:"not null;default:false"`
	TLSVersion     string     `gorm:"not null;default:''"`
	TLSCipher      string     `gorm:"not null;default:''"`
	AuthUser       string     `gorm:"not null;default:''"`

	HeaderFrom string `gorm:"not null;default:''"`
	Subject    string `gorm:"not null;default:''"`
	Size       int64  `gorm:"not null;default:0"`

	Score         int     `gorm:"not null;index"`
	Disposition   string  `gorm:"not null;index"`
	Reason        string  `gorm:"not null;default:''"`
	FindingsCount int     `gorm:"not null;default:0"`
	TopSeverity   string  `gorm:"not null;default:''"`
	ProcessingMs  float64 `gorm:"not null;default:0"`
	// Monitored: recorded in policy.mode monitor, so Disposition is what
	// enforce mode would have done and the message was delivered.
	Monitored bool `gorm:"not null;default:false"`
	// Trap: every recipient was a trap address (annotation trap=true).
	Trap bool `gorm:"not null;default:false;index"`
	// ArchivePath is the raw message's path under archive.dir, or empty.
	ArchivePath string `gorm:"not null;default:''"`

	Headers       []Header          `gorm:"type:text;serializer:json"`
	Annotations   map[string]string `gorm:"type:text;serializer:json"`
	BodyText      string            `gorm:"type:text;not null;default:''"`
	BodyTruncated bool              `gorm:"not null;default:false"`

	// State is read from quarantine_entries by a join; it is not a column.
	State string `gorm:"->;-:migration"`

	Findings  []Finding   `gorm:"foreignKey:MessageID;constraint:OnDelete:CASCADE"`
	Artifacts []Artifact  `gorm:"foreignKey:MessageID;constraint:OnDelete:CASCADE"`
	Runs      []PluginRun `gorm:"foreignKey:MessageID;constraint:OnDelete:CASCADE"`
}

type Header struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

type Finding struct {
	ID        uint   `gorm:"primaryKey"`
	MessageID string `gorm:"not null;index:idx_findings_message"`
	Seq       int    `gorm:"not null"`
	// The rule filter and the rule counts look findings up by rule.
	RuleID      string     `gorm:"not null;index:idx_findings_rule,priority:1"`
	ReceivedAt  time.Time  `gorm:"not null;index:idx_findings_rule,priority:2"`
	Plugin      string     `gorm:"not null;default:''"`
	Severity    string     `gorm:"not null"`
	Score       int        `gorm:"not null;default:0"` // effective score
	Title       string     `gorm:"not null;default:''"`
	Evidence    string     `gorm:"type:text;not null;default:''"`
	ArtifactIDs StringList `gorm:"type:text;not null"`
	Action      string     `gorm:"not null;default:'none'"`
}

type Artifact struct {
	ID         uint              `gorm:"primaryKey"`
	MessageID  string            `gorm:"not null;index"`
	Seq        int               `gorm:"not null"`
	ArtifactID string            `gorm:"not null"` // a1, a2, ... as the pipeline assigned it
	Type       string            `gorm:"not null"`
	Value      string            `gorm:"type:text;not null"`
	Normalized string            `gorm:"type:text;not null;default:''"`
	Source     string            `gorm:"not null;default:''"`
	Location   string            `gorm:"not null;default:''"`
	Attrs      map[string]string `gorm:"type:text;serializer:json"`
}

type PluginRun struct {
	ID        uint   `gorm:"primaryKey"`
	MessageID string `gorm:"not null;index"`
	Seq       int    `gorm:"not null"`
	// Plugin statistics are computed per plugin over a time window.
	Plugin     string      `gorm:"not null;index:idx_runs_plugin,priority:1"`
	ReceivedAt time.Time   `gorm:"not null;index:idx_runs_plugin,priority:2"`
	Phase      string      `gorm:"not null"`
	StartedAt  time.Time   `gorm:"not null"`
	DurationMs float64     `gorm:"not null;default:0"`
	Skipped    string      `gorm:"not null;default:''"`
	Error      string      `gorm:"type:text;not null;default:''"`
	Findings   int         `gorm:"not null;default:0"`
	Score      int         `gorm:"not null;default:0"`
	Metrics    []RunMetric `gorm:"foreignKey:RunID;constraint:OnDelete:CASCADE"`
}

// RunMetric is one number a plugin reported. A table rather than a JSON
// column so that sums per plugin stay plain SQL on both databases.
type RunMetric struct {
	ID    uint    `gorm:"primaryKey"`
	RunID uint    `gorm:"not null;index"`
	Name  string  `gorm:"not null"`
	Value float64 `gorm:"not null"`
}

// QuarantineEntry is the state of a held message. It carries its own copy of
// the envelope so that a release does not depend on the message record,
// which the pipeline may write after the hold.
type QuarantineEntry struct {
	MessageID string     `gorm:"primaryKey"`
	State     string     `gorm:"not null;index"`
	MailFrom  string     `gorm:"not null;default:''"`
	RcptTo    StringList `gorm:"type:text;not null"`
	Size      int64      `gorm:"not null;default:0"`
	HeldAt    time.Time  `gorm:"not null;index"`
	UpdatedAt time.Time  `gorm:"not null"`
	LastError string     `gorm:"type:text;not null;default:''"`
	// Outbound: the message came from a logged-in user, so a release may
	// go to outside recipients. Inbound mail is released to local
	// recipients only.
	Outbound bool `gorm:"not null;default:false"`
}

// StringList is stored as newline-separated text. Its elements are envelope
// addresses and artifact IDs, which cannot contain line breaks; Value drops
// any that do. Plain text keeps substring search portable.
type StringList []string

func (l StringList) Value() (driver.Value, error) {
	clean := make([]string, 0, len(l))
	for _, s := range l {
		if s != "" && !strings.ContainsAny(s, "\r\n") {
			clean = append(clean, s)
		}
	}
	return strings.Join(clean, "\n"), nil
}

func (l *StringList) Scan(src any) error {
	var s string
	switch v := src.(type) {
	case nil:
		*l = nil
		return nil
	case string:
		s = v
	case []byte:
		s = string(v)
	default:
		return errors.New("store: StringList: unsupported type")
	}
	if s == "" {
		*l = StringList{}
		return nil
	}
	*l = strings.Split(s, "\n")
	return nil
}
