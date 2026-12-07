package api

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	vconfig "github.com/pb33f/libopenapi-validator/config"
	"gopkg.in/yaml.v3"

	"scalemail/internal/auth"
	"scalemail/internal/store"
)

// specOpts skips the check for the session cookie when there is no login.
func specOpts(o Options) []vconfig.Option {
	if o.Auth == nil || !o.Auth.Enabled() {
		return []vconfig.Option{vconfig.WithoutSecurityValidation()}
	}
	return nil
}

// Cheap argon2 parameters keep the tests fast; the real ones are tested in
// package auth.
var testParams = auth.Argon2Params{Memory: 64, Time: 1, Threads: 1, SaltLen: 16, KeyLen: 32}

const testPassword = "correct horse battery"

type authEnv struct {
	*env
	svc *auth.Service
}

func newAuthEnv(t *testing.T, mod func(*Options)) *authEnv {
	t.Helper()
	var svc *auth.Service
	e := newEnv(t, func(o *Options) {
		var err error
		svc, err = auth.New(o.Store.(*store.DB), auth.Config{Mode: auth.ModeLocal, Params: testParams}, nil)
		if err != nil {
			t.Fatal(err)
		}
		o.Auth = svc
		if mod != nil {
			mod(o)
		}
	})
	return &authEnv{env: e, svc: svc}
}

func (e *authEnv) user(name string, role auth.Role) {
	e.t.Helper()
	if _, err := e.svc.CreateUser(context.Background(), name, role, testPassword); err != nil {
		e.t.Fatal(err)
	}
}

type call struct {
	method, target, body, cookie string
	header                       map[string]string
	tls                          bool
	noSpec                       bool
}

// send makes a request the way the console does (JSON body, the custom
// header) and checks request and answer against the specification.
func (e *authEnv) send(c call) *httptest.ResponseRecorder {
	e.t.Helper()
	if c.method == "" {
		c.method = http.MethodGet
	}
	build := func() *http.Request {
		r := httptest.NewRequest(c.method, "http://127.0.0.1:8080"+c.target, strings.NewReader(c.body))
		if c.body != "" {
			r.Header.Set("Content-Type", "application/json")
		}
		if c.method != http.MethodGet {
			r.Header.Set(CSRFHeader, "scalemail-ui")
		}
		if c.cookie != "" {
			r.AddCookie(&http.Cookie{Name: SessionCookie, Value: c.cookie})
		}
		for k, v := range c.header {
			r.Header.Set(k, v)
		}
		if c.tls {
			r.TLS = &tls.ConnectionState{}
		}
		return r
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, build())
	if !c.noSpec {
		if ok, errs := e.v.ValidateHttpRequestResponse(build(), rec.Result()); !ok {
			for _, err := range errs {
				e.t.Errorf("%s %s -> %d: spec: %s %s", c.method, c.target, rec.Code, err.Message, err.Reason)
				for _, se := range err.SchemaValidationErrors {
					e.t.Errorf("    %s at %s", se.Reason, se.FieldPath)
				}
			}
		}
	}
	return rec
}

func sessionCookie(rec *httptest.ResponseRecorder) *http.Cookie {
	for _, c := range rec.Result().Cookies() {
		if c.Name == SessionCookie {
			return c
		}
	}
	return nil
}

func (e *authEnv) login(name, password string) string {
	e.t.Helper()
	rec := e.send(call{method: "POST", target: "/api/auth/login", body: `{"name":"` + name + `","password":"` + password + `"}`})
	if rec.Code != 200 {
		e.t.Fatalf("login %s: %d %s", name, rec.Code, rec.Body)
	}
	c := sessionCookie(rec)
	if c == nil || c.Value == "" {
		e.t.Fatal("login set no cookie")
	}
	return c.Value
}

func TestRouteTableCoversRouterAndSpec(t *testing.T) {
	s, _ := newServer(Options{})
	for _, p := range s.patterns {
		if _, ok := routeAccess[p]; !ok {
			t.Errorf("route %q has no entry in routeAccess", p)
		}
	}
	for p := range routeAccess {
		if !slices.Contains(s.patterns, p) {
			t.Errorf("routeAccess entry %q is not a registered route", p)
		}
	}

	data, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var spec struct {
		Paths map[string]map[string]yaml.Node `yaml:"paths"`
	}
	if err := yaml.Unmarshal(data, &spec); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for path, ops := range spec.Paths {
		for method, node := range ops {
			if method == "parameters" {
				continue
			}
			var op struct {
				MinRole   string                 `yaml:"x-min-role"`
				Security  *[]map[string][]string `yaml:"security"`
				Responses map[string]any         `yaml:"responses"`
			}
			if err := node.Decode(&op); err != nil {
				t.Fatal(path, method, err)
			}
			pattern := strings.ToUpper(method) + " /api" + path
			seen[pattern] = true
			want, ok := routeAccess[pattern]
			if !ok {
				t.Errorf("%s is in the specification but not in routeAccess", pattern)
				continue
			}
			if op.MinRole != string(want) {
				t.Errorf("%s: x-min-role %q, routeAccess says %q", pattern, op.MinRole, want)
			}
			if _, ok := op.Responses["403"]; !ok {
				t.Errorf("%s: no 403 response documented", pattern)
			}
			public := op.Security != nil && len(*op.Security) == 0
			if public != (want == rolePublic) {
				t.Errorf("%s: security [] must mark exactly the public routes", pattern)
			}
			if _, ok := op.Responses["401"]; !ok && want != rolePublic {
				t.Errorf("%s: no 401 response documented", pattern)
			}
		}
	}
	for p := range routeAccess {
		if p != "/api/" && !seen[p] {
			t.Errorf("%s is in routeAccess but not in the specification", p)
		}
	}
}

func TestUnlistedRouteNeedsAdmin(t *testing.T) {
	if minRole("GET /api/something-new") != auth.RoleAdmin {
		t.Fatal("a route without an entry must need an administrator")
	}
}

// fill makes a concrete request target of a pattern.
func fill(pattern string) (string, string) {
	method, path, _ := strings.Cut(pattern, " ")
	path = strings.NewReplacer("{id}", "m1", "{name}", "nobody").Replace(path)
	return method, path
}

func TestRoleMatrix(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.user("root", auth.RoleAdmin)
	e.user("op", auth.RoleOperator)
	e.user("obs", auth.RoleObserver)
	cookies := map[auth.Role]string{
		auth.RoleAdmin:    e.login("root", testPassword),
		auth.RoleOperator: e.login("op", testPassword),
		auth.RoleObserver: e.login("obs", testPassword),
	}
	for pattern, min := range routeAccess {
		if min == rolePublic {
			continue
		}
		method, path := fill(pattern)
		// Bodies are deliberately missing: the role check comes first.
		if rec := e.send(call{method: method, target: path, noSpec: true}); rec.Code != 401 {
			t.Errorf("anonymous %s: %d, want 401", pattern, rec.Code)
		}
		for _, role := range []auth.Role{auth.RoleObserver, auth.RoleOperator} {
			rec := e.send(call{method: method, target: path, cookie: cookies[role], noSpec: true})
			switch {
			case !role.AtLeast(min) && rec.Code != 403:
				t.Errorf("%s %s: %d, want 403", role, pattern, rec.Code)
			case role.AtLeast(min) && (rec.Code == 401 || rec.Code == 403):
				t.Errorf("%s %s: %d, want it allowed", role, pattern, rec.Code)
			}
		}
		if method == http.MethodGet {
			if rec := e.send(call{method: method, target: path, cookie: cookies[auth.RoleAdmin], noSpec: true}); rec.Code == 401 || rec.Code == 403 {
				t.Errorf("admin %s: %d", pattern, rec.Code)
			}
		}
	}
	// Every state-changing route is closed to observers.
	for pattern, min := range routeAccess {
		m, _ := fill(pattern)
		if m != "GET" && min != rolePublic && pattern != "POST /api/auth/password" && min.Level() <= auth.RoleObserver.Level() {
			t.Errorf("observers may call state-changing %s", pattern)
		}
	}
}

func TestLoginLogout(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.user("alice", auth.RoleOperator)

	if rec := e.send(call{target: "/api/auth/me", noSpec: true}); rec.Code != 401 {
		t.Fatalf("me without session: %d", rec.Code)
	}
	if rec := e.send(call{target: "/api/health"}); rec.Code != 200 || !strings.Contains(rec.Body.String(), `"local"`) {
		t.Fatalf("health: %d %s", rec.Code, rec.Body)
	}
	wrong := e.send(call{method: "POST", target: "/api/auth/login", body: `{"name":"alice","password":"wrong password!"}`})
	unknown := e.send(call{method: "POST", target: "/api/auth/login", body: `{"name":"mallory","password":"wrong password!"}`})
	if wrong.Code != 401 || unknown.Code != 401 || wrong.Body.String() != unknown.Body.String() {
		t.Fatalf("failures must look the same: %d %s / %d %s", wrong.Code, wrong.Body, unknown.Code, unknown.Body)
	}
	if !strings.Contains(wrong.Body.String(), "wrong user name or password") {
		t.Errorf("message: %s", wrong.Body)
	}

	rec := e.send(call{method: "POST", target: "/api/auth/login", body: `{"name":"Alice","password":"` + testPassword + `"}`})
	if rec.Code != 200 {
		t.Fatalf("login: %d %s", rec.Code, rec.Body)
	}
	c := sessionCookie(rec)
	if c == nil || !c.HttpOnly || c.SameSite != http.SameSiteStrictMode || c.Path != "/" || c.Secure {
		t.Fatalf("cookie over plain HTTP: %+v", c)
	}
	if len(c.Value) != 43 {
		t.Errorf("session ID is not 256 bits in base64url: %d chars", len(c.Value))
	}
	if rec.Header().Get("Cache-Control") != "no-store" {
		t.Error("API answers must not be cached")
	}
	var me meView
	_ = json.Unmarshal(rec.Body.Bytes(), &me)
	if me != (meView{Name: "alice", Role: "operator", AuthMode: "local"}) {
		t.Errorf("me: %+v", me)
	}
	if rec := e.send(call{target: "/api/auth/me", cookie: c.Value}); rec.Code != 200 {
		t.Fatalf("me: %d", rec.Code)
	}
	// Only the hash of the ID is stored.
	if _, _, err := e.db.GetSession(context.Background(), c.Value); err == nil {
		t.Error("the session ID is stored in clear")
	}

	if rec := e.send(call{method: "POST", target: "/api/auth/logout", cookie: c.Value}); rec.Code != 204 {
		t.Fatalf("logout: %d", rec.Code)
	} else if cl := sessionCookie(rec); cl == nil || cl.MaxAge >= 0 {
		t.Error("logout must clear the cookie")
	}
	if rec := e.send(call{target: "/api/auth/me", cookie: c.Value, noSpec: true}); rec.Code != 401 {
		t.Fatalf("me after logout: %d", rec.Code)
	} else if cl := sessionCookie(rec); cl == nil || cl.MaxAge >= 0 {
		t.Error("a dead cookie must be cleared")
	}
	// Logout without a session is harmless.
	if rec := e.send(call{method: "POST", target: "/api/auth/logout"}); rec.Code != 204 {
		t.Fatalf("logout without session: %d", rec.Code)
	}
}

func TestCookieSecure(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.user("alice", auth.RoleObserver)
	body := `{"name":"alice","password":"` + testPassword + `"}`
	if c := sessionCookie(e.send(call{method: "POST", target: "/api/auth/login", body: body, tls: true})); c == nil || !c.Secure {
		t.Errorf("over TLS the cookie must be Secure: %+v", c)
	}
	e2 := newAuthEnv(t, func(o *Options) { o.CookieSecure = true })
	e2.user("alice", auth.RoleObserver)
	if c := sessionCookie(e2.send(call{method: "POST", target: "/api/auth/login", body: body})); c == nil || !c.Secure {
		t.Errorf("with cookie_secure the cookie must be Secure: %+v", c)
	}
}

func TestLoginRotatesSession(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.user("alice", auth.RoleObserver)
	old := e.login("alice", testPassword)
	rec := e.send(call{method: "POST", target: "/api/auth/login", cookie: old, body: `{"name":"alice","password":"` + testPassword + `"}`})
	c := sessionCookie(rec)
	if rec.Code != 200 || c == nil || c.Value == old {
		t.Fatalf("second login: %d %+v", rec.Code, c)
	}
	if rec := e.send(call{target: "/api/auth/me", cookie: old}); rec.Code != 401 {
		t.Errorf("the session sent along to login must end: %d", rec.Code)
	}
}

func TestLoginCSRF(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.user("alice", auth.RoleObserver)
	body := `{"name":"alice","password":"` + testPassword + `"}`
	for _, h := range []map[string]string{
		{"Content-Type": "text/plain", CSRFHeader: ""},
		{"Origin": "http://evil.test"},
		{"Sec-Fetch-Site": "cross-site"},
		{"Host": "evil.test"},
	} {
		r := httptest.NewRequest("POST", "http://127.0.0.1:8080/api/auth/login", strings.NewReader(body))
		r.Header.Set("Content-Type", "application/json")
		for k, v := range h {
			if v == "" {
				r.Header.Del(k)
			} else {
				r.Header.Set(k, v)
			}
		}
		if h["Host"] != "" {
			r.Host = h["Host"]
		}
		rec := httptest.NewRecorder()
		e.h.ServeHTTP(rec, r)
		if rec.Code != 403 || sessionCookie(rec) != nil {
			t.Errorf("%v: %d", h, rec.Code)
		}
	}
}

func TestLoginThrottle(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.user("alice", auth.RoleObserver)
	bad := `{"name":"alice","password":"not the password"}`
	for i := 0; i < 5; i++ {
		if rec := e.send(call{method: "POST", target: "/api/auth/login", body: bad}); rec.Code != 401 {
			t.Fatalf("failure %d: %d", i, rec.Code)
		}
	}
	rec := e.send(call{method: "POST", target: "/api/auth/login", body: `{"name":"alice","password":"` + testPassword + `"}`})
	if rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
		t.Fatalf("after 5 failures even the right password waits: %d %q", rec.Code, rec.Header().Get("Retry-After"))
	}
}

func TestTrustedProxy(t *testing.T) {
	s, _ := newServer(Options{})
	r := httptest.NewRequest("GET", "/", nil)
	r.RemoteAddr = "10.0.0.5:4000"
	r.Header.Set("X-Forwarded-For", "203.0.113.9")
	if got := s.clientIP(r); got != "10.0.0.5" {
		t.Errorf("untrusted peer: %s", got)
	}
	s2, _ := newServer(Options{TrustedProxies: []netip.Prefix{netip.MustParsePrefix("10.0.0.0/8")}})
	r.Header.Set("X-Forwarded-For", "198.51.100.1, 203.0.113.9, 10.0.0.7")
	if got := s2.clientIP(r); got != "203.0.113.9" {
		t.Errorf("trusted proxy: %s", got)
	}
}

func TestChangePassword(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.user("alice", auth.RoleObserver)
	a := e.login("alice", testPassword)
	b := e.login("alice", testPassword)
	if rec := e.send(call{method: "POST", target: "/api/auth/password", cookie: a,
		body: `{"current_password":"nope nope nope","new_password":"another long secret"}`}); rec.Code != 400 {
		t.Fatalf("wrong current password: %d", rec.Code)
	}
	if rec := e.send(call{method: "POST", target: "/api/auth/password", cookie: a,
		body: `{"current_password":"` + testPassword + `","new_password":"short"}`}); rec.Code != 400 {
		t.Fatalf("short password: %d", rec.Code)
	}
	rec := e.send(call{method: "POST", target: "/api/auth/password", cookie: a,
		body: `{"current_password":"` + testPassword + `","new_password":"another long secret"}`})
	if rec.Code != 204 {
		t.Fatalf("change: %d %s", rec.Code, rec.Body)
	}
	fresh := sessionCookie(rec)
	for _, old := range []string{a, b} {
		if rec := e.send(call{target: "/api/auth/me", cookie: old}); rec.Code != 401 {
			t.Errorf("old session survives a password change: %d", rec.Code)
		}
	}
	if fresh == nil {
		t.Fatal("no new cookie")
	}
	if rec := e.send(call{target: "/api/auth/me", cookie: fresh.Value}); rec.Code != 200 {
		t.Errorf("new session: %d", rec.Code)
	}
	e.login("alice", "another long secret")
}

func TestUserManagement(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.user("root", auth.RoleAdmin)
	admin := e.login("root", testPassword)

	if rec := e.send(call{method: "POST", target: "/api/users", cookie: admin,
		body: `{"name":"Bob","role":"observer","password":"bob"}`}); rec.Code != 400 {
		t.Fatalf("short password: %d", rec.Code)
	}
	if rec := e.send(call{method: "POST", target: "/api/users", cookie: admin,
		body: `{"name":"bob","role":"observer","password":"bob"}`}); rec.Code != 400 {
		t.Fatalf("password = name: %d", rec.Code)
	}
	rec := e.send(call{method: "POST", target: "/api/users", cookie: admin,
		body: `{"name":"Bob","role":"observer","password":"` + testPassword + `"}`})
	if rec.Code != 201 || !strings.Contains(rec.Body.String(), `"name":"bob"`) {
		t.Fatalf("create: %d %s", rec.Code, rec.Body)
	}
	if rec := e.send(call{method: "POST", target: "/api/users", cookie: admin,
		body: `{"name":"bob","role":"observer","password":"` + testPassword + `"}`}); rec.Code != 409 {
		t.Fatalf("duplicate: %d", rec.Code)
	}
	bob := e.login("bob", testPassword)

	// A role change ends bob's sessions.
	if rec := e.send(call{method: "PATCH", target: "/api/users/bob", cookie: admin, body: `{"role":"operator"}`}); rec.Code != 200 {
		t.Fatalf("role: %d %s", rec.Code, rec.Body)
	}
	if rec := e.send(call{target: "/api/auth/me", cookie: bob}); rec.Code != 401 {
		t.Errorf("session survives a role change: %d", rec.Code)
	}
	bob = e.login("bob", testPassword)
	if rec := e.send(call{method: "PATCH", target: "/api/users/bob", cookie: admin, body: `{"disabled":true}`}); rec.Code != 200 {
		t.Fatalf("disable: %d", rec.Code)
	}
	if rec := e.send(call{target: "/api/auth/me", cookie: bob}); rec.Code != 401 {
		t.Errorf("session survives disabling: %d", rec.Code)
	}
	if rec := e.send(call{method: "POST", target: "/api/auth/login", body: `{"name":"bob","password":"` + testPassword + `"}`}); rec.Code != 401 {
		t.Errorf("disabled user signs in: %d", rec.Code)
	}
	if rec := e.send(call{method: "PATCH", target: "/api/users/bob", cookie: admin, body: `{"disabled":false}`}); rec.Code != 200 {
		t.Fatalf("enable: %d", rec.Code)
	}
	bob = e.login("bob", testPassword)
	if rec := e.send(call{method: "POST", target: "/api/users/bob/password", cookie: admin, body: `{"password":"a new long password"}`}); rec.Code != 204 {
		t.Fatalf("reset: %d", rec.Code)
	}
	if rec := e.send(call{target: "/api/auth/me", cookie: bob}); rec.Code != 401 {
		t.Errorf("session survives a password reset: %d", rec.Code)
	}

	// Last administrator.
	for _, c := range []call{
		{method: "PATCH", target: "/api/users/root", body: `{"role":"operator"}`},
		{method: "PATCH", target: "/api/users/root", body: `{"disabled":true}`},
		{method: "DELETE", target: "/api/users/root"},
	} {
		c.cookie = admin
		if rec := e.send(c); rec.Code != 409 {
			t.Errorf("%s %s %s: %d, want 409", c.method, c.target, c.body, rec.Code)
		}
	}
	if rec := e.send(call{method: "PATCH", target: "/api/users/bob", cookie: admin, body: `{"role":"admin"}`}); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	// Two administrators: root still cannot delete or disable themselves,
	// but may step down.
	if rec := e.send(call{method: "DELETE", target: "/api/users/root", cookie: admin}); rec.Code != 409 {
		t.Errorf("delete self: %d", rec.Code)
	}
	if rec := e.send(call{method: "PATCH", target: "/api/users/root", cookie: admin, body: `{"disabled":true}`}); rec.Code != 409 {
		t.Errorf("disable self: %d", rec.Code)
	}
	bob = e.login("bob", "a new long password")
	if rec := e.send(call{method: "DELETE", target: "/api/users/root", cookie: bob}); rec.Code != 204 {
		t.Fatalf("delete other admin: %d", rec.Code)
	}
	if rec := e.send(call{target: "/api/users", cookie: admin}); rec.Code != 401 {
		t.Errorf("deleted user's session: %d", rec.Code)
	}
	if rec := e.send(call{method: "PATCH", target: "/api/users/bob", cookie: bob, body: `{"role":"observer"}`}); rec.Code != 409 {
		t.Errorf("demote last admin: %d", rec.Code)
	}
	if rec := e.send(call{method: "DELETE", target: "/api/users/ghost", cookie: bob}); rec.Code != 404 {
		t.Errorf("delete unknown: %d", rec.Code)
	}
	rec = e.send(call{target: "/api/users", cookie: bob})
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "argon2") || strings.Contains(rec.Body.String(), "hash") {
		t.Errorf("list: %d %s", rec.Code, rec.Body)
	}
}

func TestAuditLog(t *testing.T) {
	e := newAuthEnv(t, nil)
	e.user("root", auth.RoleAdmin)
	e.user("op", auth.RoleOperator)
	e.user("obs", auth.RoleObserver)
	e.send(call{method: "POST", target: "/api/auth/login", body: `{"name":"op","password":"bad password 1"}`})
	e.send(call{method: "POST", target: "/api/auth/login", body: `{"name":"nobody","password":"secret typed as name"}`})
	op := e.login("op", testPassword)
	obs := e.login("obs", testPassword)
	admin := e.login("root", testPassword)
	if rec := e.send(call{method: "POST", target: "/api/messages/m1/release", cookie: op}); rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	if rec := e.send(call{method: "DELETE", target: "/api/messages/m3", cookie: op}); rec.Code != 204 {
		t.Fatal(rec.Code)
	}
	e.send(call{method: "POST", target: "/api/users", cookie: admin, body: `{"name":"eve","role":"observer","password":"` + testPassword + `"}`})
	e.send(call{method: "DELETE", target: "/api/users/eve", cookie: admin})
	e.send(call{method: "POST", target: "/api/auth/logout", cookie: obs})

	if rec := e.send(call{target: "/api/audit", cookie: e.login("obs", testPassword)}); rec.Code != 403 {
		t.Fatalf("observer reads the audit log: %d", rec.Code)
	}
	rec := e.send(call{target: "/api/audit", cookie: op})
	if rec.Code != 200 {
		t.Fatal(rec.Code)
	}
	var page struct {
		Items []auditView `json:"items"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &page)
	type key struct{ user, action, target, result string }
	var got []key
	for _, it := range page.Items {
		got = append(got, key{it.User, it.Action, it.Target, it.Result})
		if it.ClientIP == "" {
			t.Errorf("no client address: %+v", it)
		}
	}
	for _, want := range []key{
		{"op", "login", "", "failure"},
		{"(unknown)", "login", "", "failure"},
		{"op", "login", "", "success"},
		{"op", "message.release", "m1", "success"},
		{"op", "message.delete", "m3", "success"},
		{"root", "user.create", "eve", "success"},
		{"root", "user.delete", "eve", "success"},
		{"obs", "logout", "", "success"},
	} {
		if !slices.Contains(got, want) {
			t.Errorf("missing %+v in %+v", want, got)
		}
	}
	if strings.Contains(rec.Body.String(), "secret typed as name") || strings.Contains(rec.Body.String(), "bad password") || strings.Contains(rec.Body.String(), "nobody") {
		t.Error("the audit log shows an attempted password or unknown name")
	}
	if page.Items[0].ID < page.Items[len(page.Items)-1].ID {
		t.Error("not newest first")
	}

	rec = e.send(call{target: "/api/audit?action=message.release&limit=1", cookie: op})
	_ = json.Unmarshal(rec.Body.Bytes(), &page)
	if len(page.Items) != 1 || page.Items[0].Action != "message.release" {
		t.Errorf("filter: %s", rec.Body)
	}
	rec = e.send(call{target: "/api/audit?user=root&limit=2", cookie: op})
	var p2 struct {
		Items      []auditView `json:"items"`
		NextCursor string      `json:"next_cursor"`
	}
	_ = json.Unmarshal(rec.Body.Bytes(), &p2)
	if len(p2.Items) != 2 || p2.NextCursor == "" {
		t.Fatalf("paging: %s", rec.Body)
	}
	rec = e.send(call{target: "/api/audit?user=root&limit=2&cursor=" + p2.NextCursor, cookie: op})
	_ = json.Unmarshal(rec.Body.Bytes(), &p2)
	if len(p2.Items) == 0 || p2.Items[0].User != "root" {
		t.Errorf("second page: %s", rec.Body)
	}
	if rec := e.send(call{target: "/api/audit?action=bogus", cookie: op, noSpec: true}); rec.Code != 400 {
		t.Errorf("bad action: %d", rec.Code)
	}
}

func TestModeNone(t *testing.T) {
	var svc *auth.Service
	e := newEnv(t, func(o *Options) {
		svc, _ = auth.New(o.Store.(*store.DB), auth.Config{Mode: auth.ModeNone, Params: testParams}, nil)
		o.Auth = svc
	})
	rec := e.do(req{target: "/api/auth/me"})
	if rec.Code != 200 || !strings.Contains(rec.Body.String(), `"role":"admin"`) || !strings.Contains(rec.Body.String(), `"auth_mode":"none"`) {
		t.Fatalf("me: %d %s", rec.Code, rec.Body)
	}
	if rec := e.do(req{method: "POST", target: "/api/auth/login", header: map[string]string{CSRFHeader: "1", "Content-Type": "application/json"}, noSpec: true}); rec.Code != 409 {
		t.Errorf("login in mode none: %d", rec.Code)
	}
	if rec := e.post("POST", "/api/messages/m1/release"); rec.Code != 200 {
		t.Fatalf("release: %d", rec.Code)
	}
	// Actions are still audited, as anonymous.
	rec = e.do(req{target: "/api/audit"})
	if !strings.Contains(rec.Body.String(), `"user":"anonymous","action":"message.release"`) {
		t.Errorf("audit: %s", rec.Body)
	}
}
