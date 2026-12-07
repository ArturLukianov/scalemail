package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"scalemail/internal/auth"
	"scalemail/internal/blocklist"
	"scalemail/internal/store"
)

// BlocklistService is the blocklist the API shows and edits;
// *blocklist.Service.
type BlocklistService interface {
	List(ctx context.Context, f store.BlocklistFilter) (store.BlocklistPage, error)
	Get(ctx context.Context, id uint) (*blocklist.Entry, error)
	Add(ctx context.Context, in blocklist.Input, by string, force bool) (*blocklist.Entry, error)
	AddMany(ctx context.Context, values []string, in blocklist.Input, by string, force bool) (blocklist.BulkResult, error)
	Update(ctx context.Context, id uint, p blocklist.Patch) (before, after *blocklist.Entry, err error)
	Delete(ctx context.Context, id uint) (*blocklist.Entry, error)
	Lookup(value string) []blocklist.Entry
}

type blocklistView struct {
	ID        uint       `json:"id"`
	Kind      string     `json:"kind"`
	Value     string     `json:"value"`
	Display   string     `json:"display"`
	Action    string     `json:"action"`
	Note      string     `json:"note"`
	Source    string     `json:"source"`
	ExpiresAt *time.Time `json:"expires_at,omitempty"`
	Expired   bool       `json:"expired"`
	CreatedBy string     `json:"created_by"`
	CreatedAt time.Time  `json:"created_at"`
	UpdatedAt time.Time  `json:"updated_at"`
	Hits      int64      `json:"hits"`
	LastHitAt *time.Time `json:"last_hit_at,omitempty"`
}

func toBlocklistView(e *blocklist.Entry, now time.Time) blocklistView {
	v := blocklistView{
		ID: e.ID, Kind: e.Kind, Value: e.Value, Display: blocklist.Display(e.Kind, e.Value), Action: e.Action,
		Note: e.Note, Source: e.Source, Expired: blocklist.Expired(e, now), CreatedBy: e.CreatedBy,
		CreatedAt: e.CreatedAt.UTC(), UpdatedAt: e.UpdatedAt.UTC(), Hits: e.Hits,
	}
	if e.ExpiresAt != nil {
		t := e.ExpiresAt.UTC()
		v.ExpiresAt = &t
	}
	if e.LastHitAt != nil {
		t := e.LastHitAt.UTC()
		v.LastHitAt = &t
	}
	return v
}

func (s *server) blocklistOn(w http.ResponseWriter) bool {
	if s.opts.Blocklist == nil {
		writeError(w, http.StatusNotFound, "blocklist not available")
		return false
	}
	return true
}

func (s *server) listBlocklist(w http.ResponseWriter, r *http.Request) {
	if !s.blocklistOn(w) {
		return
	}
	q := r.URL.Query()
	f := store.BlocklistFilter{
		Query: q.Get("q"), Kind: q.Get("kind"), Action: q.Get("action"), State: q.Get("state"),
		Source: q.Get("source"), Cursor: q.Get("cursor"), Limit: 100,
	}
	for _, c := range []struct {
		name, val string
		allowed   []string
	}{
		{"kind", f.Kind, []string{blocklist.KindAddress, blocklist.KindDomain}},
		{"action", f.Action, []string{blocklist.ActionReject, blocklist.ActionQuarantine}},
		{"state", f.State, []string{"active", "expired"}},
		{"source", f.Source, []string{blocklist.SourceConsole, blocklist.SourceConfig}},
	} {
		if c.val != "" && !slices.Contains(c.allowed, c.val) {
			writeError(w, http.StatusBadRequest, c.name+" must be one of "+strings.Join(c.allowed, ", "))
			return
		}
	}
	if len(f.Query) > 256 {
		writeError(w, http.StatusBadRequest, "q is limited to 256 bytes")
		return
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 500 {
			writeError(w, http.StatusBadRequest, "limit must be an integer from 1 to 500")
			return
		}
		f.Limit = n
	}
	page, err := s.opts.Blocklist.List(r.Context(), f)
	if errors.Is(err, store.ErrBadCursor) {
		writeError(w, http.StatusBadRequest, "invalid cursor")
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	now := time.Now()
	out := struct {
		Items      []blocklistView `json:"items"`
		Total      int64           `json:"total"`
		NextCursor string          `json:"next_cursor,omitempty"`
		MaxEntries int             `json:"max_entries"`
	}{Items: make([]blocklistView, 0, len(page.Items)), Total: page.Total, NextCursor: page.NextCursor, MaxEntries: blocklist.MaxEntries}
	for i := range page.Items {
		out.Items = append(out.Items, toBlocklistView(&page.Items[i], now))
	}
	writeJSON(w, http.StatusOK, out)
}

// maxLookupValues bounds GET /api/blocklist/lookup.
const maxLookupValues = 10

func (s *server) lookupBlocklist(w http.ResponseWriter, r *http.Request) {
	if !s.blocklistOn(w) {
		return
	}
	values := r.URL.Query()["value"]
	if len(values) == 0 || len(values) > maxLookupValues {
		writeError(w, http.StatusBadRequest, fmt.Sprintf("give 1 to %d values", maxLookupValues))
		return
	}
	type result struct {
		Value   string          `json:"value"`
		Entries []blocklistView `json:"entries"`
	}
	out := struct {
		Items []result `json:"items"`
	}{Items: []result{}}
	now := time.Now()
	for _, v := range values {
		if len(v) > blocklist.MaxValueBytes {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("a value is limited to %d bytes", blocklist.MaxValueBytes))
			return
		}
		res := result{Value: v, Entries: []blocklistView{}}
		for _, e := range s.opts.Blocklist.Lookup(v) {
			res.Entries = append(res.Entries, toBlocklistView(&e, now))
		}
		out.Items = append(out.Items, res)
	}
	writeJSON(w, http.StatusOK, out)
}

type blocklistInput struct {
	Kind      string     `json:"kind"`
	Value     string     `json:"value"`
	Action    string     `json:"action"`
	Note      string     `json:"note"`
	ExpiresAt *time.Time `json:"expires_at"`
	Force     bool       `json:"force"`
}

// mayForce answers 403 when a user below administrator asks to override a
// warning, and reports whether the request may go on.
func (s *server) mayForce(w http.ResponseWriter, r *http.Request, force bool) bool {
	if force && !userOf(r).Can(auth.RoleAdmin) {
		writeError(w, http.StatusForbidden, "only administrators can override this warning")
		return false
	}
	return true
}

// blocklistError answers for an error of the blocklist service.
func (s *server) blocklistError(w http.ResponseWriter, r *http.Request, err error) {
	var c *blocklist.Conflict
	var ex *blocklist.ExistsError
	switch {
	case errors.As(err, &c):
		writeJSON(w, http.StatusConflict, map[string]any{"error": c.Msg, "needs_force": c.Forceable})
	case errors.As(err, &ex):
		writeJSON(w, http.StatusConflict, map[string]any{"error": ex.Error(), "needs_force": false, "entry_id": ex.Entry.ID})
	case blocklist.IsValueError(err):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, blocklist.ErrNotFound):
		writeError(w, http.StatusNotFound, "no such blocklist entry")
	case errors.Is(err, blocklist.ErrReadOnly), errors.Is(err, blocklist.ErrFull):
		writeError(w, http.StatusConflict, err.Error())
	default:
		s.internalError(w, r, err)
	}
}

func describeEntry(e *blocklist.Entry) string {
	d := e.Kind + ", " + e.Action
	if e.ExpiresAt != nil {
		d += ", expires " + e.ExpiresAt.UTC().Format(time.RFC3339)
	}
	if e.Note != "" {
		d += ", note: " + e.Note
	}
	return d
}

func (s *server) addBlocklist(w http.ResponseWriter, r *http.Request) {
	if !s.blocklistOn(w) {
		return
	}
	var in blocklistInput
	if !decodeJSON(w, r, &in) || !s.mayForce(w, r, in.Force) {
		return
	}
	e, err := s.opts.Blocklist.Add(r.Context(), blocklist.Input{
		Kind: in.Kind, Value: in.Value, Action: in.Action, Note: in.Note, ExpiresAt: in.ExpiresAt,
	}, userName(r), in.Force)
	if err != nil {
		s.audit(r, auth.ActionBlocklistAdd, auditValue(in.Value), auth.ResultFailure, err.Error())
		s.blocklistError(w, r, err)
		return
	}
	detail := describeEntry(e)
	if in.Force {
		detail += ", forced"
	}
	s.audit(r, auth.ActionBlocklistAdd, e.Value, auth.ResultSuccess, detail)
	s.log.Info("api: blocklist entry added", "user", userName(r), "id", e.ID, "kind", e.Kind, "value", e.Value, "action", e.Action)
	writeJSON(w, http.StatusCreated, toBlocklistView(e, time.Now()))
}

// maxBulkBody leaves room for MaxBulk values of an ordinary length.
const maxBulkBody = 60 << 10

func (s *server) bulkBlocklist(w http.ResponseWriter, r *http.Request) {
	if !s.blocklistOn(w) {
		return
	}
	var in struct {
		Text      string     `json:"text"`
		Kind      string     `json:"kind"`
		Action    string     `json:"action"`
		Note      string     `json:"note"`
		ExpiresAt *time.Time `json:"expires_at"`
		Force     bool       `json:"force"`
	}
	if !decodeJSONLimit(w, r, &in, maxBulkBody) || !s.mayForce(w, r, in.Force) {
		return
	}
	values := blocklist.SplitValues(in.Text)
	if len(values) == 0 {
		writeError(w, http.StatusBadRequest, "no values given")
		return
	}
	res, err := s.opts.Blocklist.AddMany(r.Context(), values, blocklist.Input{
		Kind: in.Kind, Action: in.Action, Note: in.Note, ExpiresAt: in.ExpiresAt,
	}, userName(r), in.Force)
	if err != nil {
		s.blocklistError(w, r, err)
		return
	}
	for i := range res.Added {
		s.audit(r, auth.ActionBlocklistAdd, res.Added[i].Value, auth.ResultSuccess, describeEntry(&res.Added[i])+", bulk")
	}
	s.log.Info("api: blocklist bulk add", "user", userName(r), "added", len(res.Added), "skipped", len(res.Skipped))
	now := time.Now()
	out := struct {
		Added   []blocklistView  `json:"added"`
		Skipped []blocklist.Skip `json:"skipped"`
	}{Added: make([]blocklistView, 0, len(res.Added)), Skipped: res.Skipped}
	for i := range res.Added {
		out.Added = append(out.Added, toBlocklistView(&res.Added[i], now))
	}
	writeJSON(w, http.StatusOK, out)
}

// optTime is a JSON field that may be absent, null or a time.
type optTime struct {
	Set  bool
	Time *time.Time
}

func (o *optTime) UnmarshalJSON(b []byte) error {
	o.Set = true
	if string(b) == "null" {
		o.Time = nil
		return nil
	}
	var t time.Time
	if err := json.Unmarshal(b, &t); err != nil {
		return err
	}
	o.Time = &t
	return nil
}

func entryID(w http.ResponseWriter, r *http.Request) (uint, bool) {
	id, err := strconv.ParseUint(r.PathValue("id"), 10, 32)
	if err != nil || id == 0 {
		writeError(w, http.StatusNotFound, "no such blocklist entry")
		return 0, false
	}
	return uint(id), true
}

func (s *server) getBlocklist(w http.ResponseWriter, r *http.Request) {
	if !s.blocklistOn(w) {
		return
	}
	id, ok := entryID(w, r)
	if !ok {
		return
	}
	e, err := s.opts.Blocklist.Get(r.Context(), id)
	if err != nil {
		s.blocklistError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, toBlocklistView(e, time.Now()))
}

func (s *server) patchBlocklist(w http.ResponseWriter, r *http.Request) {
	if !s.blocklistOn(w) {
		return
	}
	id, ok := entryID(w, r)
	if !ok {
		return
	}
	var in struct {
		Action    *string `json:"action"`
		Note      *string `json:"note"`
		ExpiresAt optTime `json:"expires_at"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	before, after, err := s.opts.Blocklist.Update(r.Context(), id, blocklist.Patch{
		Action: in.Action, Note: in.Note, SetExpiry: in.ExpiresAt.Set, ExpiresAt: in.ExpiresAt.Time,
	})
	if err != nil {
		if !errors.Is(err, blocklist.ErrNotFound) {
			s.audit(r, auth.ActionBlocklistUpdate, "#"+strconv.FormatUint(uint64(id), 10), auth.ResultFailure, err.Error())
		}
		s.blocklistError(w, r, err)
		return
	}
	s.audit(r, auth.ActionBlocklistUpdate, after.Value, auth.ResultSuccess, changes(before, after))
	writeJSON(w, http.StatusOK, toBlocklistView(after, time.Now()))
}

// changes says what an update changed, for the audit log.
func changes(a, b *blocklist.Entry) string {
	var parts []string
	if a.Action != b.Action {
		parts = append(parts, "action "+a.Action+" -> "+b.Action)
	}
	exp := func(t *time.Time) string {
		if t == nil {
			return "never"
		}
		return t.UTC().Format(time.RFC3339)
	}
	if exp(a.ExpiresAt) != exp(b.ExpiresAt) {
		parts = append(parts, "expires "+exp(a.ExpiresAt)+" -> "+exp(b.ExpiresAt))
	}
	if a.Note != b.Note {
		parts = append(parts, "note: "+b.Note)
	}
	if len(parts) == 0 {
		return "no change"
	}
	return strings.Join(parts, ", ")
}

func (s *server) deleteBlocklist(w http.ResponseWriter, r *http.Request) {
	if !s.blocklistOn(w) {
		return
	}
	id, ok := entryID(w, r)
	if !ok {
		return
	}
	e, err := s.opts.Blocklist.Delete(r.Context(), id)
	if err != nil {
		if errors.Is(err, blocklist.ErrReadOnly) {
			s.audit(r, auth.ActionBlocklistDelete, "#"+strconv.FormatUint(uint64(id), 10), auth.ResultFailure, err.Error())
		}
		s.blocklistError(w, r, err)
		return
	}
	s.audit(r, auth.ActionBlocklistDelete, e.Value, auth.ResultSuccess, describeEntry(e))
	s.log.Info("api: blocklist entry deleted", "user", userName(r), "id", e.ID, "value", e.Value)
	w.WriteHeader(http.StatusNoContent)
}

// auditValue bounds a value that failed validation for the audit log.
func auditValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) > 128 {
		v = v[:128]
	}
	return v
}
