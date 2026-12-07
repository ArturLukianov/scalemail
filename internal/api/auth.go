package api

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"math"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"scalemail/internal/auth"
	"scalemail/internal/store"
)

// SessionCookie is the name of the session cookie.
const SessionCookie = "scalemail_session"

// rolePublic marks routes that need no session.
const rolePublic auth.Role = "public"

// routeAccess is the least role each route needs, by its ServeMux pattern.
// A route without an entry needs an administrator: a new endpoint is closed
// to everybody else until it is listed here (and in api/openapi.yaml as
// x-min-role).
var routeAccess = map[string]auth.Role{
	"GET /api/health":       rolePublic,
	"POST /api/auth/login":  rolePublic,
	"POST /api/auth/logout": rolePublic,
	"/api/":                 rolePublic, // the 404 for unknown API paths

	"GET /api/auth/me":                       auth.RoleObserver,
	"POST /api/auth/password":                auth.RoleObserver, // own password only
	"GET /api/messages":                      auth.RoleObserver,
	"GET /api/messages/{id}":                 auth.RoleObserver,
	"GET /api/messages/{id}/raw":             auth.RoleObserver,
	"GET /api/messages/{id}/archive":         auth.RoleOperator,
	"GET /api/stats/overview":                auth.RoleObserver,
	"GET /api/stats/plugins":                 auth.RoleObserver,
	"GET /api/stats/plugins/{name}/errors":   auth.RoleObserver,
	"GET /api/stats/problems":                auth.RoleObserver,
	"GET /api/campaigns":                     auth.RoleObserver,
	"GET /api/campaigns/{id}":                auth.RoleObserver,
	"GET /api/rules":                         auth.RoleObserver,
	"GET /api/feeds":                         auth.RoleObserver,
	"GET /api/config":                        auth.RoleObserver,
	"GET /api/context":                       auth.RoleObserver,
	"POST /api/messages/{id}/release":        auth.RoleOperator,
	"DELETE /api/messages/{id}":              auth.RoleOperator,
	"PUT /api/context":                       auth.RoleOperator,
	"DELETE /api/context":                    auth.RoleOperator,
	"GET /api/audit":                         auth.RoleOperator,
	"GET /api/blocklist":                     auth.RoleObserver,
	"GET /api/blocklist/lookup":              auth.RoleObserver,
	"POST /api/blocklist":                    auth.RoleOperator,
	"POST /api/blocklist/bulk":               auth.RoleOperator,
	"GET /api/blocklist/{id}":                auth.RoleObserver,
	"PATCH /api/blocklist/{id}":              auth.RoleOperator,
	"DELETE /api/blocklist/{id}":             auth.RoleOperator,
	"GET /api/posture":                       auth.RoleObserver,
	"GET /api/posture/{domain}":              auth.RoleObserver,
	"GET /api/posture/{domain}/reports":      auth.RoleObserver,
	"GET /api/posture/{domain}/reports/{id}": auth.RoleObserver,
	"POST /api/posture/check":                auth.RoleOperator,

	"GET /api/users":                  auth.RoleAdmin,
	"POST /api/users":                 auth.RoleAdmin,
	"PATCH /api/users/{name}":         auth.RoleAdmin,
	"DELETE /api/users/{name}":        auth.RoleAdmin,
	"POST /api/users/{name}/password": auth.RoleAdmin,
}

func minRole(pattern string) auth.Role {
	if r, ok := routeAccess[pattern]; ok {
		return r
	}
	return auth.RoleAdmin
}

type ctxKey int

const userKey ctxKey = 0

// userOf is who makes the request; nil on public routes without a session.
func userOf(r *http.Request) *auth.User {
	u, _ := r.Context().Value(userKey).(*auth.User)
	return u
}

func (s *server) authMode() string {
	if s.opts.Auth == nil {
		return auth.ModeNone
	}
	return s.opts.Auth.Mode()
}

// route registers h under pattern behind the role check.
func (s *server) route(mux *http.ServeMux, pattern string, h http.HandlerFunc) {
	s.patterns = append(s.patterns, pattern)
	mux.Handle(pattern, s.authorize(minRole(pattern), h))
}

// authorize lets a request through when its session's user has at least
// min, answering 401 without a valid session and 403 with too low a role.
func (s *server) authorize(min auth.Role, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		u, err := s.sessionUser(w, r)
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		if u != nil {
			r = r.WithContext(context.WithValue(r.Context(), userKey, u))
		}
		switch {
		case min == rolePublic:
		case u == nil:
			writeError(w, http.StatusUnauthorized, "sign in first")
			return
		case !u.Can(min):
			writeError(w, http.StatusForbidden, "your role does not allow this")
			return
		}
		next(w, r)
	}
}

// sessionUser resolves the session cookie. With auth.mode none everybody is
// auth.Anonymous, an administrator.
func (s *server) sessionUser(w http.ResponseWriter, r *http.Request) (*auth.User, error) {
	if s.opts.Auth == nil || !s.opts.Auth.Enabled() {
		return auth.Anonymous, nil
	}
	c, err := r.Cookie(SessionCookie)
	if err != nil || c.Value == "" {
		return nil, nil
	}
	u, err := s.opts.Auth.Authenticate(r.Context(), c.Value)
	if errors.Is(err, auth.ErrNoSession) {
		s.clearCookie(w, r)
		return nil, nil
	}
	return u, err
}

func (s *server) secureCookie(r *http.Request) bool { return r.TLS != nil || s.opts.CookieSecure }

func (s *server) setCookie(w http.ResponseWriter, r *http.Request, token string) {
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: token, Path: "/",
		HttpOnly: true, Secure: s.secureCookie(r), SameSite: http.SameSiteStrictMode,
	})
}

func (s *server) clearCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{
		Name: SessionCookie, Value: "", Path: "/", MaxAge: -1,
		HttpOnly: true, Secure: s.secureCookie(r), SameSite: http.SameSiteStrictMode,
	})
}

// clientIP is the address the request came from: the TCP peer, or, when
// the peer is a trusted proxy, the nearest address in X-Forwarded-For that
// is not a trusted proxy.
func (s *server) clientIP(r *http.Request) string {
	peer := r.RemoteAddr
	if h, _, err := net.SplitHostPort(peer); err == nil {
		peer = h
	}
	addr, err := netip.ParseAddr(peer)
	if err != nil {
		return peer
	}
	addr = addr.Unmap()
	if !s.trusted(addr) {
		return addr.String()
	}
	var hops []string
	for _, v := range r.Header.Values("X-Forwarded-For") {
		hops = append(hops, strings.Split(v, ",")...)
	}
	for i := len(hops) - 1; i >= 0; i-- {
		a, err := netip.ParseAddr(strings.TrimSpace(hops[i]))
		if err != nil {
			break
		}
		addr = a.Unmap()
		if !s.trusted(addr) {
			break
		}
	}
	return addr.String()
}

func (s *server) trusted(a netip.Addr) bool {
	for _, p := range s.opts.TrustedProxies {
		if p.Contains(a) {
			return true
		}
	}
	return false
}

// audit records an action of the request's user.
func (s *server) audit(r *http.Request, action, target, result, detail string) {
	if s.opts.Auth == nil {
		return
	}
	name := ""
	if u := userOf(r); u != nil {
		name = u.Name
	}
	s.opts.Auth.Audit(r.Context(), name, action, target, result, s.clientIP(r), detail)
}

func resultOf(ok bool) string {
	if ok {
		return auth.ResultSuccess
	}
	return auth.ResultFailure
}

// decodeJSON reads one JSON object without unknown fields from a body of
// type application/json, answering 4xx itself when it cannot.
func decodeJSON(w http.ResponseWriter, r *http.Request, into any) bool {
	return decodeJSONLimit(w, r, into, 8<<10)
}

func decodeJSONLimit(w http.ResponseWriter, r *http.Request, into any, limit int64) bool {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != "application/json" {
		writeError(w, http.StatusUnsupportedMediaType, "the body must be application/json")
		return false
	}
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, limit))
	dec.DisallowUnknownFields()
	err := dec.Decode(into)
	if err == nil && dec.Decode(&struct{}{}) != io.EOF {
		err = errors.New("more than one JSON value")
	}
	if err != nil {
		writeError(w, http.StatusBadRequest, "invalid JSON body")
		return false
	}
	return true
}

type meView struct {
	Name     string `json:"name"`
	Role     string `json:"role"`
	AuthMode string `json:"auth_mode"`
}

func (s *server) me(u *auth.User) meView {
	return meView{Name: u.Name, Role: string(u.Role), AuthMode: s.authMode()}
}

func (s *server) getMe(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, s.me(userOf(r)))
}

func (s *server) health(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok", "auth_mode": s.authMode()})
}

func writeThrottled(w http.ResponseWriter, te *auth.ThrottledError) {
	w.Header().Set("Retry-After", strconv.Itoa(int(math.Ceil(te.Wait.Seconds()))))
	writeError(w, http.StatusTooManyRequests, te.Error())
}

func (s *server) login(w http.ResponseWriter, r *http.Request) {
	if s.opts.Auth == nil || !s.opts.Auth.Enabled() {
		writeError(w, http.StatusConflict, auth.ErrLoginOff.Error())
		return
	}
	var in struct {
		Name     string `json:"name"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	old := ""
	if c, err := r.Cookie(SessionCookie); err == nil {
		old = c.Value
	}
	token, u, err := s.opts.Auth.Login(r.Context(), in.Name, in.Password, s.clientIP(r), old)
	var te *auth.ThrottledError
	switch {
	case errors.As(err, &te):
		writeThrottled(w, te)
		return
	case errors.Is(err, auth.ErrBadCredentials):
		writeError(w, http.StatusUnauthorized, err.Error())
		return
	case err != nil:
		s.internalError(w, r, err)
		return
	}
	s.setCookie(w, r, token)
	s.log.Info("api: signed in", "user", u.Name, "remote", s.clientIP(r))
	writeJSON(w, http.StatusOK, s.me(u))
}

func (s *server) logout(w http.ResponseWriter, r *http.Request) {
	if s.opts.Auth != nil && s.opts.Auth.Enabled() {
		if c, err := r.Cookie(SessionCookie); err == nil {
			if u, err := s.opts.Auth.Logout(r.Context(), c.Value); err == nil {
				r = r.WithContext(context.WithValue(r.Context(), userKey, u))
				s.audit(r, auth.ActionLogout, "", auth.ResultSuccess, "")
			}
		}
		s.clearCookie(w, r)
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) changePassword(w http.ResponseWriter, r *http.Request) {
	if s.opts.Auth == nil || !s.opts.Auth.Enabled() {
		writeError(w, http.StatusConflict, auth.ErrLoginOff.Error())
		return
	}
	var in struct {
		Current string `json:"current_password"`
		New     string `json:"new_password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	u := userOf(r)
	token, err := s.opts.Auth.ChangePassword(r.Context(), u, in.Current, in.New)
	var te *auth.ThrottledError
	switch {
	case errors.As(err, &te):
		writeThrottled(w, te)
		return
	case isUserError(err):
		s.audit(r, auth.ActionPasswordChange, u.Name, auth.ResultFailure, "")
		writeError(w, http.StatusBadRequest, err.Error())
		return
	case err != nil:
		s.internalError(w, r, err)
		return
	}
	s.audit(r, auth.ActionPasswordChange, u.Name, auth.ResultSuccess, "")
	s.setCookie(w, r, token)
	w.WriteHeader(http.StatusNoContent)
}

// isUserError reports errors whose text is meant for the client.
func isUserError(err error) bool {
	for _, e := range []error{
		auth.ErrWrongPassword, auth.ErrPasswordShort, auth.ErrPasswordLong, auth.ErrPasswordName,
		auth.ErrBadName, auth.ErrBadRole, auth.ErrNoSession,
	} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

type userView struct {
	Name        string     `json:"name"`
	Role        string     `json:"role"`
	Disabled    bool       `json:"disabled"`
	CreatedAt   time.Time  `json:"created_at"`
	LastLoginAt *time.Time `json:"last_login_at,omitempty"`
}

func toUserView(u *auth.User) userView {
	v := userView{Name: u.Name, Role: string(u.Role), Disabled: u.Disabled, CreatedAt: u.CreatedAt.UTC()}
	if u.LastLoginAt != nil {
		t := u.LastLoginAt.UTC()
		v.LastLoginAt = &t
	}
	return v
}

// users answers 409 when user management is not available, and reports
// whether it is.
func (s *server) users(w http.ResponseWriter) bool {
	if s.opts.Auth == nil || !s.opts.Auth.Enabled() {
		writeError(w, http.StatusConflict, auth.ErrLoginOff.Error())
		return false
	}
	return true
}

// userError answers for an error of user management.
func (s *server) userError(w http.ResponseWriter, r *http.Request, err error) {
	switch {
	case errors.Is(err, auth.ErrNoUser):
		writeError(w, http.StatusNotFound, err.Error())
	case errors.Is(err, auth.ErrUserExists), errors.Is(err, auth.ErrLastAdmin), errors.Is(err, auth.ErrSelf):
		writeError(w, http.StatusConflict, err.Error())
	case isUserError(err):
		writeError(w, http.StatusBadRequest, err.Error())
	default:
		s.internalError(w, r, err)
	}
}

func (s *server) listUsers(w http.ResponseWriter, r *http.Request) {
	if !s.users(w) {
		return
	}
	list, err := s.opts.Auth.ListUsers(r.Context())
	if err != nil {
		s.internalError(w, r, err)
		return
	}
	out := items[userView]{Items: make([]userView, 0, len(list))}
	for i := range list {
		out.Items = append(out.Items, toUserView(&list[i]))
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *server) createUser(w http.ResponseWriter, r *http.Request) {
	if !s.users(w) {
		return
	}
	var in struct {
		Name     string `json:"name"`
		Role     string `json:"role"`
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	u, err := s.opts.Auth.CreateUser(r.Context(), in.Name, auth.Role(in.Role), in.Password)
	target := strings.ToLower(strings.TrimSpace(in.Name))
	if len(target) > 64 {
		target = target[:64]
	}
	if err != nil {
		s.audit(r, auth.ActionUserCreate, target, auth.ResultFailure, in.Role)
		s.userError(w, r, err)
		return
	}
	s.audit(r, auth.ActionUserCreate, u.Name, auth.ResultSuccess, string(u.Role))
	writeJSON(w, http.StatusCreated, toUserView(u))
}

func (s *server) patchUser(w http.ResponseWriter, r *http.Request) {
	if !s.users(w) {
		return
	}
	var in struct {
		Role     *string `json:"role"`
		Disabled *bool   `json:"disabled"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	name := r.PathValue("name")
	cur, err := s.opts.Auth.GetUser(r.Context(), name)
	if err != nil {
		s.userError(w, r, err)
		return
	}
	if in.Disabled != nil && *in.Disabled && userOf(r).Name == cur.Name {
		writeError(w, http.StatusConflict, "you cannot disable your own account")
		return
	}
	u := cur
	if in.Role != nil && auth.Role(*in.Role) != cur.Role {
		u, err = s.opts.Auth.SetRole(r.Context(), name, auth.Role(*in.Role))
		s.audit(r, auth.ActionUserRole, cur.Name, resultOf(err == nil), string(cur.Role)+" -> "+*in.Role)
		if err != nil {
			s.userError(w, r, err)
			return
		}
	}
	if in.Disabled != nil && *in.Disabled != cur.Disabled {
		action := auth.ActionUserEnable
		if *in.Disabled {
			action = auth.ActionUserDisable
		}
		u, err = s.opts.Auth.SetDisabled(r.Context(), name, *in.Disabled)
		s.audit(r, action, cur.Name, resultOf(err == nil), "")
		if err != nil {
			s.userError(w, r, err)
			return
		}
	}
	writeJSON(w, http.StatusOK, toUserView(u))
}

func (s *server) resetPassword(w http.ResponseWriter, r *http.Request) {
	if !s.users(w) {
		return
	}
	var in struct {
		Password string `json:"password"`
	}
	if !decodeJSON(w, r, &in) {
		return
	}
	name := r.PathValue("name")
	err := s.opts.Auth.ResetPassword(r.Context(), name, in.Password)
	if errors.Is(err, auth.ErrNoUser) {
		s.userError(w, r, err)
		return
	}
	s.audit(r, auth.ActionUserPassword, strings.ToLower(name), resultOf(err == nil), "")
	if err != nil {
		s.userError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *server) deleteUser(w http.ResponseWriter, r *http.Request) {
	if !s.users(w) {
		return
	}
	name := r.PathValue("name")
	err := s.opts.Auth.DeleteUser(r.Context(), userOf(r), name)
	if errors.Is(err, auth.ErrNoUser) {
		s.userError(w, r, err)
		return
	}
	s.audit(r, auth.ActionUserDelete, strings.ToLower(name), resultOf(err == nil), "")
	if err != nil {
		s.userError(w, r, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

type auditView struct {
	ID       uint      `json:"id"`
	Time     time.Time `json:"time"`
	User     string    `json:"user"`
	Action   string    `json:"action"`
	Target   string    `json:"target,omitempty"`
	Result   string    `json:"result"`
	ClientIP string    `json:"client_ip,omitempty"`
	Detail   string    `json:"detail,omitempty"`
}

func (s *server) listAudit(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	f := store.AuditFilter{Action: q.Get("action"), User: q.Get("user"), Cursor: q.Get("cursor"), Limit: 50}
	if f.Action != "" && !slices.Contains(auth.AuditActions, f.Action) {
		writeError(w, http.StatusBadRequest, "action must be one of "+strings.Join(auth.AuditActions, ", "))
		return
	}
	if len(f.User) > 256 {
		writeError(w, http.StatusBadRequest, "user is limited to 256 bytes")
		return
	}
	if v := q.Get("limit"); v != "" {
		n, err := strconv.Atoi(v)
		if err != nil || n < 1 || n > 200 {
			writeError(w, http.StatusBadRequest, "limit must be an integer from 1 to 200")
			return
		}
		f.Limit = n
	}
	out := struct {
		Items      []auditView `json:"items"`
		NextCursor string      `json:"next_cursor,omitempty"`
	}{Items: []auditView{}}
	if s.opts.Auth != nil {
		page, err := s.opts.Auth.ListAudit(r.Context(), f)
		if errors.Is(err, store.ErrBadCursor) {
			writeError(w, http.StatusBadRequest, "invalid cursor")
			return
		}
		if err != nil {
			s.internalError(w, r, err)
			return
		}
		out.NextCursor = page.NextCursor
		for _, e := range page.Items {
			out.Items = append(out.Items, auditView{ID: e.ID, Time: e.Time.UTC(), User: e.User, Action: e.Action,
				Target: e.Target, Result: e.Result, ClientIP: e.ClientIP, Detail: e.Detail})
		}
	}
	writeJSON(w, http.StatusOK, out)
}

func userName(r *http.Request) string {
	if u := userOf(r); u != nil {
		return u.Name
	}
	return ""
}
