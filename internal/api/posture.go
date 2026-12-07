package api

import (
	"context"
	"errors"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"scalemail/internal/auth"
	"scalemail/internal/posture"
)

// PostureService is the domain posture monitor; *posture.Service.
type PostureService interface {
	Overview(ctx context.Context) (*posture.Overview, error)
	Domain(ctx context.Context, domain string) (*posture.DomainDetail, error)
	CheckNow(ctx context.Context, domain string, wait time.Duration) (bool, error)
	RetryAfter() time.Duration
	Problems(ctx context.Context) ([]posture.Problem, error)
	Reports(ctx context.Context, domain string, since time.Time, source string) (*posture.ReportsView, error)
	Report(ctx context.Context, domain, id string) (*posture.ReportDetail, error)
}

// checkWait is how long POST /api/posture/check waits for the run before
// answering 202; below the request timeout.
const checkWait = 20 * time.Second

func (s *server) postureOn(w http.ResponseWriter) bool {
	if s.opts.Posture == nil {
		writeError(w, http.StatusNotFound, "domain posture is not enabled")
		return false
	}
	return true
}

func pathDomain(r *http.Request) string {
	return strings.ToLower(strings.TrimSuffix(r.PathValue("domain"), "."))
}

func (s *server) postureError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, posture.ErrUnknown):
		writeError(w, http.StatusNotFound, "not an own domain")
	case errors.Is(err, posture.ErrNoReport):
		writeError(w, http.StatusNotFound, "no such report")
	default:
		s.internalError(w, r, err)
	}
}

func (s *server) getPosture(w http.ResponseWriter, r *http.Request) {
	if !s.postureOn(w) {
		return
	}
	out, err := s.opts.Posture.Overview(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) getPostureDomain(w http.ResponseWriter, r *http.Request) {
	if !s.postureOn(w) {
		return
	}
	out, err := s.opts.Posture.Domain(r.Context(), pathDomain(r))
	if err != nil {
		s.postureError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) checkPosture(w http.ResponseWriter, r *http.Request) {
	if !s.postureOn(w) {
		return
	}
	var in struct {
		Domain string `json:"domain"`
	}
	if r.ContentLength != 0 && r.Header.Get("Content-Type") != "" {
		if !decodeJSON(w, r, &in) {
			return
		}
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(in.Domain), "."))
	target := domain
	if target == "" {
		target = "all domains"
	}
	done, err := s.opts.Posture.CheckNow(r.Context(), domain, checkWait)
	switch {
	case errors.Is(err, posture.ErrUnknown):
		writeError(w, http.StatusNotFound, "not an own domain")
		return
	case errors.Is(err, posture.ErrRateLimited):
		w.Header().Set("Retry-After", strconv.Itoa(int(s.opts.Posture.RetryAfter().Seconds())+1))
		writeError(w, http.StatusTooManyRequests, err.Error())
		return
	case errors.Is(err, posture.ErrBusy):
		writeJSON(w, http.StatusAccepted, map[string]any{"done": false, "running": true})
		return
	case err != nil:
		s.internalError(w, r, err)
		return
	}
	s.audit(r, auth.ActionPostureCheck, target, auth.ResultSuccess, "")
	s.log.Info("api: posture check requested", "user", userName(r), "domain", target, "done", done)
	if !done {
		writeJSON(w, http.StatusAccepted, map[string]any{"done": false, "running": true})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"done": true, "running": false})
}

// reportWindow reads since= for the reports view: 7d, 30d (default) or 90d.
func reportWindow(r *http.Request) (time.Duration, bool) {
	switch r.URL.Query().Get("since") {
	case "7d":
		return 7 * 24 * time.Hour, true
	case "", "30d":
		return 30 * 24 * time.Hour, true
	case "90d":
		return 90 * 24 * time.Hour, true
	}
	return 0, false
}

func (s *server) getPostureReports(w http.ResponseWriter, r *http.Request) {
	if !s.postureOn(w) {
		return
	}
	win, ok := reportWindow(r)
	if !ok {
		writeError(w, http.StatusBadRequest, "since must be 7d, 30d or 90d")
		return
	}
	source := r.URL.Query().Get("source")
	if source != "" {
		ip, err := netip.ParseAddr(source)
		if err != nil {
			writeError(w, http.StatusBadRequest, "source must be an IP address")
			return
		}
		source = ip.Unmap().WithZone("").String()
	}
	out, err := s.opts.Posture.Reports(r.Context(), pathDomain(r), time.Now().Add(-win), source)
	if err != nil {
		s.postureError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) getPostureReport(w http.ResponseWriter, r *http.Request) {
	if !s.postureOn(w) {
		return
	}
	id := r.PathValue("id")
	if len(id) > 32 {
		writeError(w, http.StatusNotFound, "no such report")
		return
	}
	out, err := s.opts.Posture.Report(r.Context(), pathDomain(r), id)
	if err != nil {
		s.postureError(w, r, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}
