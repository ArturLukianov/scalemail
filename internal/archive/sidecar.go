package archive

import (
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"

	"scalemail/internal/core"
)

// Sidecar is <id>.json next to an archived <id>.eml: what the gateway knew
// about the message besides its bytes. Everything in it but the times and
// the verdict is attacker-controlled text; it is data for eval/replay,
// never shown as markup.
type Sidecar struct {
	ID          string            `json:"id"`
	QueueID     string            `json:"queue_id,omitempty"`
	ReceivedAt  time.Time         `json:"received_at"`
	Direction   string            `json:"direction"`
	Envelope    Envelope          `json:"envelope"`
	Disposition string            `json:"disposition"` // the pipeline's verdict (would-be in monitor mode)
	Score       int               `json:"score"`
	Reason      string            `json:"reason,omitempty"`
	Annotations map[string]string `json:"annotations,omitempty"`
	Findings    []Finding         `json:"findings,omitempty"`
}

type Envelope struct {
	ClientIP       string   `json:"client_ip,omitempty"`
	ClientHostname string   `json:"client_hostname,omitempty"`
	Helo           string   `json:"helo,omitempty"`
	MailFrom       string   `json:"mail_from"`
	RcptTo         []string `json:"rcpt_to"`
	TLS            bool     `json:"tls,omitempty"`
	TLSVersion     string   `json:"tls_version,omitempty"`
	AuthUser       string   `json:"auth_user,omitempty"`
}

type Finding struct {
	RuleID   string `json:"rule_id"`
	Plugin   string `json:"plugin"`
	Severity string `json:"severity"`
	Score    int    `json:"score"`
	Action   string `json:"action,omitempty"`
	Title    string `json:"title,omitempty"`
	Evidence string `json:"evidence,omitempty"`
}

// Bounds: a sidecar stays small whatever plugins produced.
const (
	maxSideFindings = 200
	maxSideText     = 2048
	maxSideAnn      = 200
)

func clip(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

var actionNames = map[core.Action]string{core.ActionQuarantine: "quarantine", core.ActionReject: "reject"}

// NewSidecar describes a processed message.
func NewSidecar(r *core.Result) Sidecar {
	m := r.Message
	e := m.Envelope
	s := Sidecar{
		ID: m.ID, QueueID: m.QueueID, ReceivedAt: m.ReceivedAt.UTC(), Direction: m.Direction.String(),
		Envelope: Envelope{ClientIP: e.ClientIP, ClientHostname: e.ClientHostname, Helo: e.Helo, MailFrom: e.MailFrom,
			RcptTo: e.RcptTo, TLS: e.TLS, TLSVersion: e.TLSVersion, AuthUser: e.AuthUser},
		Disposition: r.Verdict.Disposition.String(), Score: r.Verdict.Score, Reason: r.Verdict.Reason,
	}
	if s.Envelope.RcptTo == nil {
		s.Envelope.RcptTo = []string{}
	}
	if len(m.Annotations) > 0 {
		s.Annotations = map[string]string{}
		for k, v := range m.Annotations {
			if len(s.Annotations) >= maxSideAnn {
				break
			}
			s.Annotations[k] = clip(v, maxSideText)
		}
	}
	for i, f := range m.Findings {
		if i == maxSideFindings {
			break
		}
		s.Findings = append(s.Findings, Finding{
			RuleID: f.RuleID, Plugin: f.Plugin, Severity: f.Severity.String(), Score: f.EffectiveScore(),
			Action: actionNames[f.Action], Title: clip(f.Title, maxSideText), Evidence: clip(f.Evidence, maxSideText),
		})
	}
	return s
}

// ReadSidecar reads the sidecar of an archived .eml file (same path, .json).
func ReadSidecar(emlPath string) (*Sidecar, error) {
	b, err := os.ReadFile(strings.TrimSuffix(emlPath, ".eml") + ".json")
	if err != nil {
		return nil, err
	}
	var s Sidecar
	if err := json.Unmarshal(b, &s); err != nil {
		return nil, fmt.Errorf("sidecar: %w", err)
	}
	return &s, nil
}

// Severity and action names back to core values, for replay.
var severities = map[string]core.Severity{"info": core.SeverityInfo, "notice": core.SeverityNotice,
	"warning": core.SeverityWarning, "error": core.SeverityError, "critical": core.SeverityCritical}

// CoreFinding turns a recorded finding back into a core.Finding.
func (f Finding) CoreFinding() core.Finding {
	cf := core.Finding{RuleID: f.RuleID, Plugin: f.Plugin, Severity: severities[f.Severity], Score: f.Score,
		Title: f.Title, Evidence: f.Evidence}
	switch f.Action {
	case "quarantine":
		cf.Action = core.ActionQuarantine
	case "reject":
		cf.Action = core.ActionReject
	}
	return cf
}
