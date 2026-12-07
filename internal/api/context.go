package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"scalemail/internal/auth"
	"scalemail/internal/core"
	"scalemail/internal/orgctx"
)

// ContextService is the company context the API shows and edits;
// *orgctx.Service.
type ContextService interface {
	State() orgctx.State
	Update(ctx context.Context, in core.OrgContext) (orgctx.State, error)
	Reset(ctx context.Context) (orgctx.State, error)
}

// maxContextBody leaves room for JSON escaping around the 16 KiB the value
// itself may have.
const maxContextBody = 32 << 10

type contextState struct {
	Context   core.OrgContext `json:"context"`
	Source    string          `json:"source"`
	UpdatedAt *time.Time      `json:"updated_at,omitempty"`
	Revision  string          `json:"revision"`
	Config    core.OrgContext `json:"config"`
	Limits    orgctx.Limits   `json:"limits"`
}

type validationError struct {
	Error    string           `json:"error"`
	Problems []orgctx.Problem `json:"problems"`
}

func toContextState(st orgctx.State) contextState {
	out := contextState{Source: st.Source, Limits: orgctx.DefaultLimits}
	if st.Context != nil {
		out.Context, out.Revision = *st.Context, st.Context.Revision
	}
	if st.Config != nil {
		out.Config = *st.Config
	}
	if !st.UpdatedAt.IsZero() {
		t := st.UpdatedAt.UTC()
		out.UpdatedAt = &t
	}
	return out
}

func (s *server) getContext(w http.ResponseWriter, r *http.Request) {
	if s.opts.Context == nil {
		writeError(w, http.StatusNotFound, "company context not available")
		return
	}
	writeJSON(w, http.StatusOK, toContextState(s.opts.Context.State()))
}

// contextWrite applies the rules for requests that change the context, on
// top of the guard's: the custom header is required even with a JSON body.
func (s *server) contextWrite(w http.ResponseWriter, r *http.Request) bool {
	if s.opts.Context == nil {
		writeError(w, http.StatusNotFound, "company context not available")
		return false
	}
	if r.Header.Get(CSRFHeader) == "" {
		writeError(w, http.StatusForbidden, "changing the company context needs the "+CSRFHeader+" header")
		return false
	}
	return true
}

func (s *server) putContext(w http.ResponseWriter, r *http.Request) {
	if !s.contextWrite(w, r) {
		return
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "the body must be application/json")
		return
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxContextBody))
	dec.DisallowUnknownFields()
	var in core.OrgContext
	err := dec.Decode(&in)
	if err == nil {
		if dec.Decode(&struct{}{}) != io.EOF {
			err = errors.New("more than one JSON value")
		}
	}
	if err != nil {
		var mbe *http.MaxBytesError
		if errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, "the body is limited to 32 KiB")
			return
		}
		writeJSON(w, http.StatusBadRequest, validationError{Error: "invalid JSON: " + err.Error(), Problems: []orgctx.Problem{}})
		return
	}
	st, err := s.opts.Context.Update(r.Context(), in)
	s.audit(r, auth.ActionContextUpdate, "context", resultOf(err == nil), "")
	if ve, ok := orgctx.IsValidation(err); ok {
		writeJSON(w, http.StatusBadRequest, validationError{Error: ve.Error(), Problems: ve.Problems})
		return
	}
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.log.Info("api: company context updated", "remote", s.clientIP(r), "user", userName(r), "revision", st.Context.Revision)
	writeJSON(w, http.StatusOK, toContextState(st))
}

func (s *server) deleteContext(w http.ResponseWriter, r *http.Request) {
	if !s.contextWrite(w, r) {
		return
	}
	st, err := s.opts.Context.Reset(r.Context())
	s.audit(r, auth.ActionContextReset, "context", resultOf(err == nil), "")
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	s.log.Info("api: company context reset to the configuration file", "remote", s.clientIP(r), "user", userName(r), "revision", st.Context.Revision)
	writeJSON(w, http.StatusOK, toContextState(st))
}
