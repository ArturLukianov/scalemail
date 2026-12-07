package api

import (
	"context"
	"time"

	"scalemail/internal/core"
)

// FeedStatus is the state of one indicator feed, as the feeds package
// (task 5) knows it.
type FeedStatus struct {
	Name        string
	URL         string // without credentials
	Indicators  int
	LastSuccess time.Time // zero if never
	LastError   string
	Matches     int // findings this feed caused since start
}

// FeedProvider serves GET /api/feeds. It must be cheap and safe for
// concurrent use: it is called on every request.
type FeedProvider interface {
	FeedStatus(ctx context.Context) []FeedStatus
}

// PluginStatus describes one configured plugin as it is running.
type PluginStatus struct {
	Name    string // configured name, as in config.Plugin.Name
	Version string
	// Healthy is the result of the last health check of a remote plugin;
	// nil when not checked (built-in plugins).
	Healthy *bool
	Rules   []core.RuleInfo
}

// PluginProvider supplies versions, health and declared rules for
// GET /api/stats/plugins and GET /api/rules. Safe for concurrent use.
type PluginProvider interface {
	PluginStatus(ctx context.Context) []PluginStatus
}

// StaticPlugins is a PluginProvider over plugin infos fixed at start-up,
// keyed by configured name. It reports no health.
type StaticPlugins map[string]core.PluginInfo

func (s StaticPlugins) PluginStatus(context.Context) []PluginStatus {
	out := make([]PluginStatus, 0, len(s))
	for name, info := range s {
		out = append(out, PluginStatus{Name: name, Version: info.Version, Rules: info.Rules})
	}
	return out
}
