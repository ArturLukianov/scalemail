// Package debug is the built-in test plugin "debug-header". It scores a
// message by what the sender writes in X-Lab-Score and X-Lab-Action, so the
// lab can drive every disposition before real analyzers exist.
// X-Lab-Action is "quarantine", "reject", or "error", which makes the plugin
// fail so that its on_error setting decides.
//
// Anybody can set those headers, so the plugin refuses to load unless its
// settings say i_know_this_is_for_testing: true. Never enable it on a real
// mail server.
package debug

import (
	"context"
	"errors"
	"strconv"
	"strings"

	"scalemail/internal/core"
	"scalemail/internal/plugins"
)

const (
	ID         = "debug-header"
	RuleID     = "HEUR-LAB-HEADER"
	ScoreHdr   = "X-Lab-Score"
	ActionHdr  = "X-Lab-Action"
	maxHdrSize = 32
)

type settings struct {
	IKnowThisIsForTesting bool `yaml:"i_know_this_is_for_testing"`
}

func init() {
	plugins.Register(ID, New)
}

func New(decode func(into any) error) (core.Plugin, error) {
	var s settings
	if err := decode(&s); err != nil {
		return nil, err
	}
	if !s.IKnowThisIsForTesting {
		return nil, errors.New(ID + ": lets any sender choose the verdict; set i_know_this_is_for_testing: true to load it in a lab")
	}
	return plugin{}, nil
}

type plugin struct{}

func (plugin) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        ID,
		Version:     "1.0.0",
		Description: "Test plugin: score and action taken from the X-Lab-Score and X-Lab-Action headers",
		Rules: []core.RuleInfo{{
			ID:              RuleID,
			Description:     "Score or action requested by a lab test header",
			DefaultSeverity: core.SeverityWarning,
		}},
	}
}

func (plugin) Process(_ context.Context, m *core.Message) (core.Delta, error) {
	h := m.Header()
	rawScore := strings.TrimSpace(h.Get(ScoreHdr))
	rawAction := strings.ToLower(strings.TrimSpace(h.Get(ActionHdr)))
	if len(rawScore) > maxHdrSize || len(rawAction) > maxHdrSize {
		return core.Delta{}, nil
	}

	score, _ := strconv.Atoi(rawScore)
	var action core.Action
	switch rawAction {
	case "reject":
		action = core.ActionReject
	case "quarantine":
		action = core.ActionQuarantine
	case "error":
		// Lets the lab exercise on_error (tempfail) end to end.
		return core.Delta{}, errors.New(ID + ": failure requested by " + ActionHdr)
	}
	if score == 0 && action == core.ActionNone {
		return core.Delta{}, nil
	}

	sev := core.SeverityWarning
	if score == 0 {
		// An action alone must not add the warning's default score.
		sev = core.SeverityInfo
	}
	return core.Delta{Findings: []core.Finding{{
		RuleID:   RuleID,
		Severity: sev,
		Score:    score,
		Title:    "Lab test header",
		Evidence: ScoreHdr + ": " + rawScore + "; " + ActionHdr + ": " + rawAction,
		Action:   action,
	}}}, nil
}
