// Package core holds the types every part of the gateway shares: the message
// as it travels through the pipeline, what plugins may add to it, and the
// interfaces between the pipeline, the plugins and the storage.
package core

import (
	"bytes"
	"net/mail"
	"sync"
	"time"
)

type Direction int

const (
	DirectionUnspecified Direction = iota
	Inbound
	Outbound
)

func (d Direction) String() string {
	switch d {
	case Inbound:
		return "inbound"
	case Outbound:
		return "outbound"
	}
	return "unspecified"
}

// Severity follows the ModSecurity Core Rule Set levels.
type Severity int

const (
	SeverityUnspecified Severity = iota
	SeverityInfo
	SeverityNotice
	SeverityWarning
	SeverityError
	SeverityCritical
)

// DefaultScore is the anomaly score used when a finding does not set one.
func (s Severity) DefaultScore() int {
	switch s {
	case SeverityNotice:
		return 2
	case SeverityWarning:
		return 3
	case SeverityError:
		return 4
	case SeverityCritical:
		return 5
	}
	return 0
}

func (s Severity) String() string {
	return [...]string{"unspecified", "info", "notice", "warning", "error", "critical"}[s]
}

// Action is the minimum disposition a finding asks for regardless of the
// total score. The pipeline honours it only for plugins configured with
// allow_blocking.
type Action int

const (
	ActionNone Action = iota
	ActionQuarantine
	ActionReject
)

type ArtifactType int

const (
	ArtifactUnspecified ArtifactType = iota
	ArtifactURL
	ArtifactDomain
	ArtifactIP
	ArtifactEmail
	ArtifactHash       // Value is "sha256:<hex>"
	ArtifactAttachment // Value is the file name
	ArtifactQR         // Value is the decoded payload
	ArtifactText       // decoded body text; Location says which part
)

func (t ArtifactType) String() string {
	return [...]string{"unspecified", "url", "domain", "ip", "email", "hash", "attachment", "qr", "text"}[t]
}

type Envelope struct {
	ClientIP       string
	ClientHostname string
	Helo           string
	MailFrom       string
	RcptTo         []string
	TLS            bool
	TLSVersion     string
	TLSCipher      string
	AuthUser       string
}

// Artifact is a piece of data taken out of the message so that later plugins
// do not have to parse the message again.
type Artifact struct {
	// ID is assigned by the pipeline. A plugin leaves it empty to add an
	// artifact and repeats an existing ID to replace that artifact.
	ID         string
	Type       ArtifactType
	Value      string
	Normalized string
	Source     string // plugin name, set by the pipeline
	Location   string
	Attrs      map[string]string
}

// Canonical returns the normalized value when there is one.
func (a Artifact) Canonical() string {
	if a.Normalized != "" {
		return a.Normalized
	}
	return a.Value
}

type Finding struct {
	RuleID      string
	Severity    Severity
	Score       int // never negative; 0 means Severity.DefaultScore()
	Title       string
	Evidence    string
	ArtifactIDs []string
	Action      Action
	Plugin      string // set by the pipeline
}

// EffectiveScore is what the finding adds to the message score.
func (f Finding) EffectiveScore() int {
	if f.Severity == SeverityInfo || f.Score < 0 {
		return 0
	}
	if f.Score == 0 {
		return f.Severity.DefaultScore()
	}
	return f.Score
}

// Message is one mail in the pipeline. Plugins get it read-only and must not
// modify it; they return a Delta and the pipeline applies it.
type Message struct {
	ID          string
	QueueID     string // Postfix queue ID, for matching with the mail log
	ReceivedAt  time.Time
	Direction   Direction
	Envelope    Envelope
	Raw         []byte
	Artifacts   []Artifact
	Annotations map[string]string
	Findings    []Finding
	Score       int
	// Org is the company context in force when the message arrived; nil
	// when none is configured. Shared and read-only.
	Org *OrgContext

	headerOnce sync.Once
	header     mail.Header
}

// Header returns the parsed top-level header. It is empty, never nil, when
// the message cannot be parsed.
func (m *Message) Header() mail.Header {
	m.headerOnce.Do(func() {
		msg, err := mail.ReadMessage(bytes.NewReader(m.Raw))
		if err != nil {
			m.header = mail.Header{}
			return
		}
		m.header = msg.Header
	})
	return m.header
}

// ArtifactsOf returns the artifacts of one type.
func (m *Message) ArtifactsOf(t ArtifactType) []Artifact {
	var out []Artifact
	for _, a := range m.Artifacts {
		if a.Type == t {
			out = append(out, a)
		}
	}
	return out
}

// Delta is everything a plugin may add to a message.
type Delta struct {
	Artifacts   []Artifact
	Annotations map[string]string
	Findings    []Finding
	Metrics     map[string]float64
}

// Disposition is what the gateway finally does with a message.
type Disposition int

const (
	Accept     Disposition = iota // deliver unchanged apart from the gateway headers
	Tag                           // deliver, marked as suspicious
	Quarantine                    // keep for review, do not deliver
	Reject                        // refuse in the SMTP session
	TempFail                      // ask the sender to retry later
)

func (d Disposition) String() string {
	return [...]string{"accept", "tag", "quarantine", "reject", "tempfail"}[d]
}

type Verdict struct {
	Disposition Disposition
	Score       int
	Reason      string // rule ID or threshold that decided it
}
