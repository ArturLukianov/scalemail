package api

import (
	"net/http"
	"time"

	"scalemail/internal/posture"
)

// Problems are what needs the operator's attention about the gateway
// itself: enabled plugins that failed or ran slow in the window, remote
// plugins whose health check failed, feeds whose last refresh failed, and
// own-domain posture checks in warn or fail.
// The console polls it for the overview card and the navigation dots.

// slowShare: a plugin is slow when its p95 reaches this share of its
// timeout.
const slowShare = 0.5

type pluginProblem struct {
	Plugin    string     `json:"plugin"`
	Runs      int64      `json:"runs"`
	Errors    int64      `json:"errors"`
	LastError string     `json:"last_error,omitempty"`
	LastSeen  *time.Time `json:"last_seen,omitempty"`
	Slow      bool       `json:"slow"`
	P95Ms     float64    `json:"p95_ms"`
	TimeoutMs float64    `json:"timeout_ms"`
	Unhealthy bool       `json:"unhealthy"`
}

type feedProblem struct {
	Name        string     `json:"name"`
	LastError   string     `json:"last_error"`
	LastSuccess *time.Time `json:"last_success,omitempty"`
}

type problems struct {
	Plugins []pluginProblem   `json:"plugins"`
	Feeds   []feedProblem     `json:"feeds"`
	Posture []posture.Problem `json:"posture"`
}

func (s *server) problems(w http.ResponseWriter, r *http.Request) {
	win, _, ok := window(r)
	if !ok {
		writeError(w, http.StatusBadRequest, badSince)
		return
	}
	since := time.Now().Add(-win)
	out := problems{Plugins: []pluginProblem{}, Feeds: []feedProblem{}, Posture: []posture.Problem{}}
	if c := s.opts.Config; c != nil {
		aggs, err := s.opts.Store.PluginStats(r.Context(), since)
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		status := s.pluginStatus(r)
		for _, pc := range c.Plugins {
			if !pc.IsEnabled() {
				continue
			}
			p := pluginProblem{Plugin: pc.Name, TimeoutMs: float64(pc.Timeout) / float64(time.Millisecond)}
			if st, ok := status[pc.Name]; ok && st.Healthy != nil && !*st.Healthy {
				p.Unhealthy = true
			}
			if a := aggs[pc.Name]; a != nil {
				p.Runs, p.Errors, p.P95Ms = a.Runs, a.Errors, a.P95
				p.Slow = p.TimeoutMs > 0 && a.Runs > 0 && a.P95 >= slowShare*p.TimeoutMs
			}
			if p.Errors == 0 && !p.Slow && !p.Unhealthy {
				continue
			}
			if p.Errors > 0 {
				errs, err := s.opts.Store.PluginErrors(r.Context(), pc.Name, since, 1)
				if err != nil {
					s.internalError(w, r, err)
					return
				}
				if len(errs) > 0 {
					p.LastError = clip(errs[0].Error, 200)
					t := errs[0].LastSeen.UTC()
					p.LastSeen = &t
				}
			}
			out.Plugins = append(out.Plugins, p)
		}
	}
	if s.opts.Feeds != nil {
		for _, f := range s.opts.Feeds.FeedStatus(r.Context()) {
			if f.LastError == "" {
				continue
			}
			fp := feedProblem{Name: f.Name, LastError: clip(f.LastError, 200)}
			if !f.LastSuccess.IsZero() {
				t := f.LastSuccess.UTC()
				fp.LastSuccess = &t
			}
			out.Feeds = append(out.Feeds, fp)
		}
	}
	// Posture problems are the current state of the own domains, not
	// events of the window.
	if s.opts.Posture != nil {
		pp, err := s.opts.Posture.Problems(r.Context())
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		out.Posture = pp
	}
	writeJSON(w, http.StatusOK, out)
}
