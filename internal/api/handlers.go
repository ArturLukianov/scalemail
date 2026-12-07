package api

import (
	"errors"
	"io"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"scalemail/internal/archive"
	"scalemail/internal/auth"
	"scalemail/internal/config"
	"scalemail/internal/core"
	"scalemail/internal/quarantine"
	"scalemail/internal/store"
)

var (
	dispositions = []string{"accept", "tag", "quarantine", "reject", "tempfail"}
	directions   = []string{"inbound", "outbound"}
	states       = []string{store.StateNone, store.StateHeld, store.StateReleased, store.StateDeleted}
)

func (s *server) listMessages(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.Filter{
		Disposition: q.Get("disposition"),
		Direction:   q.Get("direction"),
		State:       q.Get("state"),
		Rule:        q.Get("rule"),
		Query:       q.Get("q"),
		Trap:        q.Get("trap") == "true",
		Cursor:      q.Get("cursor"),
		Limit:       50,
	}
	for _, c := range []struct {
		name, val string
		allowed   []string
	}{{"disposition", f.Disposition, dispositions}, {"direction", f.Direction, directions}, {"state", f.State, states}} {
		if c.val != "" && !slices.Contains(c.allowed, c.val) {
			writeError(w, http.StatusBadRequest, c.name+" must be one of "+strings.Join(c.allowed, ", "))
			return
		}
	}
	if len(f.Query) > 256 || len(f.Rule) > 256 {
		writeError(w, http.StatusBadRequest, "q and rule are limited to 256 bytes")
		return
	}
	if v := q.Get("min_score"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil {
			writeError(w, http.StatusBadRequest, "min_score must be an integer")
			return
		}
		f.MinScore = &n
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "limit must be an integer from 1 to 200")
			return
		}
		f.Limit = n
	}
	page, err := s.opts.Store.ListMessages(r.Context(), f)
	if errors.Is(err, store.ErrBadCursor) {
		writeError(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	out := messagePage{Items: make([]messageSummary, 0, len(page.Items)), NextCursor: page.NextCursor}
	for i := range page.Items {
		out.Items = append(out.Items, toSummary(&page.Items[i]))
	}
	writeJSON(w, http.StatusOK, out)
}

// message loads the message of the path or answers 404.
func (s *server) message(w http.ResponseWriter, r *http.Request) (*store.Message, bool) {
	m, err := s.opts.Store.GetMessage(r.Context(), r.PathValue("id"))
	if errors.Is(err, store.ErrNotFound) {
		writeError(w, http.StatusNotFound, "no such message")
		return nil, false
	}
	if err != nil {
		s.internalError(w, r, err)
		return nil, false
	}
	return m, true
}

func (s *server) getMessage(w http.ResponseWriter, r *http.Request) {
	if m, ok := s.message(w, r); ok {
		writeJSON(w, http.StatusOK, toDetail(m))
	}
}

// quarantineError maps quarantine errors to responses and reports whether
// it wrote one.
func (s *server) quarantineError(w http.ResponseWriter, r *http.Request, err error) bool {
	switch {
	case err == nil:
		return false
	case errors.Is(err, quarantine.ErrNotFound):
		writeError(w, http.StatusConflict, "message is not in quarantine")
	case errors.Is(err, quarantine.ErrConflict):
		writeError(w, http.StatusConflict, err.Error())
	case errors.Is(err, quarantine.ErrDelivery):
		s.log.Warn("api: release failed", "id", r.PathValue("id"), "error", err)
		writeError(w, http.StatusBadGateway, "re-injection into the mail server failed; the message is still held")
	default:
		s.internalError(w, r, err)
	}
	return true
}

func (s *server) releaseMessage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.message(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	if s.opts.Quarantine == nil {
		s.audit(r, auth.ActionRelease, id, auth.ResultFailure, "not in quarantine")
		writeError(w, http.StatusConflict, "message is not in quarantine")
		return
	}
	err := s.opts.Quarantine.Release(r.Context(), id)
	s.audit(r, auth.ActionRelease, id, resultOf(err == nil), errDetail(err))
	if s.quarantineError(w, r, err) {
		return
	}
	if m, ok := s.message(w, r); ok {
		writeJSON(w, http.StatusOK, toSummary(m))
	}
}

func (s *server) deleteMessage(w http.ResponseWriter, r *http.Request) {
	if _, ok := s.message(w, r); !ok {
		return
	}
	id := r.PathValue("id")
	if s.opts.Quarantine == nil {
		s.audit(r, auth.ActionDelete, id, auth.ResultFailure, "not in quarantine")
		writeError(w, http.StatusConflict, "message is not in quarantine")
		return
	}
	err := s.opts.Quarantine.Delete(r.Context(), id)
	s.audit(r, auth.ActionDelete, id, resultOf(err == nil), errDetail(err))
	if s.quarantineError(w, r, err) {
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// errDetail is a short reason for the audit log.
func errDetail(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, quarantine.ErrNotFound):
		return "not in quarantine"
	case errors.Is(err, quarantine.ErrConflict):
		return "conflict"
	case errors.Is(err, quarantine.ErrDelivery):
		return "re-injection failed"
	}
	return "error"
}

func (s *server) rawMessage(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if s.opts.Quarantine == nil {
		writeError(w, http.StatusNotFound, "raw message not kept")
		return
	}
	rc, size, err := s.opts.Quarantine.Open(r.Context(), id)
	if errors.Is(err, quarantine.ErrNotFound) {
		writeError(w, http.StatusNotFound, "raw message not kept")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	defer rc.Close()
	h := w.Header()
	h.Set("Content-Type", "message/rfc822")
	// The ID passed the quarantine's strict pattern, so it is safe here.
	h.Set("Content-Disposition", `attachment; filename="`+id+`.eml"`)
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, rc)
	}
}

// archivedMessage sends the archived raw message as a plain-text
// attachment: a browser never renders it, whatever it contains.
func (s *server) archivedMessage(w http.ResponseWriter, r *http.Request) {
	m, ok := s.message(w, r)
	if !ok {
		return
	}
	if s.opts.Archive == nil || m.ArchivePath == "" {
		writeError(w, http.StatusNotFound, "message not archived")
		return
	}
	rc, size, err := s.opts.Archive.Open(m.ArchivePath)
	if errors.Is(err, archive.ErrNotFound) {
		writeError(w, http.StatusNotFound, "message not archived")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	defer rc.Close()
	h := w.Header()
	h.Set("Content-Type", "text/plain")
	// The ID passed the archive's strict pattern when it was stored.
	h.Set("Content-Disposition", `attachment; filename="`+m.ID+`.eml"`)
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = io.Copy(w, rc)
	}
}

// window parses the since parameter: the window and the series bucket.
func window(r *http.Request) (time.Duration, time.Duration, bool) {
	switch r.URL.Query().Get("since") {
	case "1h":
		return time.Hour, 5 * time.Minute, true
	case "", "24h":
		return 24 * time.Hour, time.Hour, true
	case "7d":
		return 7 * 24 * time.Hour, 6 * time.Hour, true
	case "30d":
		return 30 * 24 * time.Hour, 24 * time.Hour, true
	}
	return 0, 0, false
}

const badSince = "since must be 1h, 24h, 7d or 30d"

func (s *server) overview(w http.ResponseWriter, r *http.Request) {
	win, bucket, ok := window(r)
	if !ok {
		writeError(w, http.StatusBadRequest, badSince)
		return
	}
	o, err := s.opts.Store.Overview(r.Context(), time.Now().Add(-win), bucket)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	out := overview{
		Total: o.Total, ByDisposition: o.ByDisposition, ByDirection: o.ByDirection,
		QuarantineHeld: o.QuarantineHeld, LLMCalls: o.LLMCalls, LLMCostUSD: o.LLMCostUSD,
		LatencyP50: o.LatencyP50, LatencyP95: o.LatencyP95,
		Series: make([]series, 0, len(o.Series)), TopRules: make([]ruleCount, 0, len(o.TopRules)),
	}
	for _, b := range o.Series {
		out.Series = append(out.Series, series{T: b.T, Counts: b.Counts})
	}
	for _, rc := range o.TopRules {
		out.TopRules = append(out.TopRules, ruleCount{RuleID: rc.RuleID, Count: rc.Count})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) pluginStatus(r *http.Request) map[string]PluginStatus {
	out := map[string]PluginStatus{}
	if s.opts.Plugins != nil {
		for _, p := range s.opts.Plugins.PluginStatus(r.Context()) {
			out[p.Name] = p
		}
	}
	return out
}

// pluginErrors lists the distinct errors of one plugin in the window.
func (s *server) pluginErrors(w http.ResponseWriter, r *http.Request) {
	win, _, ok := window(r)
	if !ok {
		writeError(w, http.StatusBadRequest, badSince)
		return
	}
	errs, err := s.opts.Store.PluginErrors(r.Context(), r.PathValue("name"), time.Now().Add(-win), 20)
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	type item struct {
		Error     string    `json:"error"`
		Count     int       `json:"count"`
		LastSeen  time.Time `json:"last_seen"`
		MessageID string    `json:"message_id"`
	}
	items := make([]item, 0, len(errs))
	for _, e := range errs {
		items = append(items, item{Error: clip(e.Error, 500), Count: e.Count, LastSeen: e.LastSeen, MessageID: e.MessageID})
	}
	writeJSON(w, http.StatusOK, map[string]any{"items": items})
}

func clip(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "..."
}

func (s *server) pluginStats(w http.ResponseWriter, r *http.Request) {
	win, _, ok := window(r)
	if !ok {
		writeError(w, http.StatusBadRequest, badSince)
		return
	}
	aggs, err := s.opts.Store.PluginStats(r.Context(), time.Now().Add(-win))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	status := s.pluginStatus(r)
	out := items[pluginStats]{Items: []pluginStats{}}
	if s.opts.Config != nil {
		for _, pc := range s.opts.Config.Plugins {
			ps := pluginStats{Plugin: pc.Name, Phase: pc.Phase, Type: pc.Type, Enabled: pc.IsEnabled(), MetricsSum: map[string]float64{}}
			if st, ok := status[pc.Name]; ok {
				ps.Version, ps.Healthy = st.Version, st.Healthy
			}
			if a := aggs[pc.Name]; a != nil {
				ps.Runs, ps.Skipped, ps.Errors, ps.Findings, ps.ScoreTotal = a.Runs, a.Skipped, a.Errors, a.Findings, a.ScoreTotal
				ps.P50, ps.P95, ps.MetricsSum = a.P50, a.P95, a.MetricsSum
			}
			out.Items = append(out.Items, ps)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// rules lists the rules the plugins declare and, after them, rules that
// fired without being declared, so that nothing that scored is hidden.
func (s *server) rules(w http.ResponseWriter, r *http.Request) {
	win, _, ok := window(r)
	if !ok {
		writeError(w, http.StatusBadRequest, badSince)
		return
	}
	counts, err := s.opts.Store.RuleCounts(r.Context(), time.Now().Add(-win))
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	type key struct{ rule, plugin string }
	byKey := map[key]store.RuleCount{}
	for _, c := range counts {
		byKey[key{c.RuleID, c.Plugin}] = c
	}
	out := items[rule]{Items: []rule{}}
	add := func(id, plugin, desc string, sev core.Severity) {
		k := key{id, plugin}
		c, seen := byKey[k]
		delete(byKey, k)
		ru := rule{ID: id, Plugin: plugin, Description: desc, Count: c.Count}
		if sev > core.SeverityUnspecified && sev <= core.SeverityCritical {
			ru.DefaultSeverity = sev.String()
		}
		if seen && !c.LastSeen.IsZero() {
			t := c.LastSeen
			ru.LastSeen = &t
		}
		out.Items = append(out.Items, ru)
	}
	status := s.pluginStatus(r)
	var order []string
	if s.opts.Config != nil {
		for _, pc := range s.opts.Config.Plugins {
			order = append(order, pc.Name)
		}
	}
	for name := range status {
		if !slices.Contains(order, name) {
			order = append(order, name)
		}
	}
	for _, name := range order {
		st, ok := status[name]
		if !ok {
			continue
		}
		rules := slices.Clone(st.Rules)
		slices.SortFunc(rules, func(a, b core.RuleInfo) int { return strings.Compare(a.ID, b.ID) })
		for _, ri := range rules {
			add(ri.ID, name, ri.Description, ri.DefaultSeverity)
		}
	}
	for _, c := range counts {
		if _, left := byKey[key{c.RuleID, c.Plugin}]; left {
			add(c.RuleID, c.Plugin, "", core.SeverityUnspecified)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) feeds(w http.ResponseWriter, r *http.Request) {
	out := items[feed]{Items: []feed{}}
	if s.opts.Feeds != nil {
		for _, f := range s.opts.Feeds.FeedStatus(r.Context()) {
			fd := feed{Name: f.Name, URL: f.URL, Indicators: f.Indicators, LastError: f.LastError, Matches: f.Matches}
			if !f.LastSuccess.IsZero() {
				t := f.LastSuccess.UTC()
				fd.LastSuccess = &t
			}
			out.Items = append(out.Items, fd)
		}
	}
	writeJSON(w, http.StatusOK, out)
}

// policy shows the configuration without addresses and plugin settings,
// which may name files with secrets.
func (s *server) policy(w http.ResponseWriter, r *http.Request) {
	out := policyView{Mode: config.ModeEnforce, LocalDomains: []string{}, Plugins: []policyPlugin{}}
	if c := s.opts.Config; c != nil {
		if c.Policy.Monitor() {
			out.Mode = config.ModeMonitor
		}
		t := c.Policy.Thresholds
		out.Thresholds = thresholds{Tag: t.Tag, Quarantine: t.Quarantine, Reject: t.Reject}
		if c.Policy.LocalDomains != nil {
			out.LocalDomains = c.Policy.LocalDomains
		}
		for _, p := range c.Plugins {
			out.Plugins = append(out.Plugins, policyPlugin{
				Name: p.Name, Type: p.Type, Phase: p.Phase, Enabled: p.IsEnabled(),
				TimeoutMs: float64(p.Timeout) / float64(time.Millisecond), OnError: string(p.OnError),
				When: p.When, AllowBlocking: p.AllowBlocking, MaxScore: p.MaxScore,
			})
		}
	}
	writeJSON(w, http.StatusOK, out)
}
