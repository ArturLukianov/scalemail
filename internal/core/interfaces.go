package core

import (
	"context"
	"time"
)

// Phase orders plugins. Within a phase plugins run in the order they are
// written in the configuration.
type Phase int

const (
	PhaseExtract   Phase = iota + 1 // take artifacts out of the message
	PhaseNormalize                  // bring artifacts to a canonical form
	PhaseCheap                      // analysis on local data only
	PhaseNetwork                    // analysis that needs DNS or a local cache of remote data
	PhaseExpensive                  // analysis that costs money or seconds
)

var phaseNames = map[string]Phase{
	"extract":   PhaseExtract,
	"normalize": PhaseNormalize,
	"cheap":     PhaseCheap,
	"network":   PhaseNetwork,
	"expensive": PhaseExpensive,
}

func ParsePhase(s string) (Phase, bool) {
	p, ok := phaseNames[s]
	return p, ok
}

func (p Phase) String() string {
	for name, v := range phaseNames {
		if v == p {
			return name
		}
	}
	return "unknown"
}

type RuleInfo struct {
	ID              string
	Description     string
	DefaultSeverity Severity
}

type PluginInfo struct {
	Name        string
	Version     string
	Description string
	Rules       []RuleInfo
}

// Plugin is implemented by built-in plugins directly and by the gRPC client
// for remote ones. Process must be safe for concurrent use and must not
// modify the message.
type Plugin interface {
	Info() PluginInfo
	Process(ctx context.Context, m *Message) (Delta, error)
}

// PluginRun records one plugin execution for one message.
type PluginRun struct {
	Plugin   string // configured name
	Phase    Phase
	Started  time.Time
	Duration time.Duration
	Skipped  string // why it did not run ("when" was false, early stop), empty if it ran
	Error    string
	Findings int
	Score    int // what this run added to the message score
	Metrics  map[string]float64
}

// Result is what the pipeline hands to the milter front end and to storage.
type Result struct {
	Message *Message
	Verdict Verdict
	Runs    []PluginRun
	// Monitored is set by the milter in policy.mode monitor: the verdict
	// was recorded but not carried out, the message was delivered.
	Monitored bool
	// ArchivePath is where the raw message was archived, relative to
	// archive.dir; empty when it was not.
	ArchivePath string
}

// Recorder stores every processed message for the UI and the measurements.
type Recorder interface {
	Record(ctx context.Context, r *Result) error
}

// QuarantineStore keeps messages that must not be delivered yet.
type QuarantineStore interface {
	// Hold stores the raw message. The milter then tells Postfix to discard it.
	Hold(ctx context.Context, m *Message) error
	// Release re-injects a held message into Postfix, bypassing the gateway.
	Release(ctx context.Context, messageID string) error
	Delete(ctx context.Context, messageID string) error
}
