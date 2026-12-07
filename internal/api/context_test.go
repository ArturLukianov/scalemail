package api

import (
	"bytes"
	"context"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"scalemail/internal/orgctx"
)

// withContext gives the test API a context service on the test database.
func withContext(t *testing.T, logs *bytes.Buffer) *env {
	t.Helper()
	return newEnv(t, func(o *Options) {
		log := slog.New(slog.NewTextHandler(logs, nil))
		svc, err := orgctx.NewService(context.Background(), o.Config.Context, o.Config.Policy.LocalDomains, nil, log)
		if err != nil {
			t.Fatal(err)
		}
		o.Context = svc
		o.Logger = log
	})
}

// send makes a request with a body and checks it and the answer against
// the specification unless noSpec.
func (e *env) send(method, body string, header map[string]string, noSpec bool) *httptest.ResponseRecorder {
	e.t.Helper()
	hr := httptest.NewRequest(method, "http://127.0.0.1:8080/api/context", strings.NewReader(body))
	for k, v := range header {
		hr.Header.Set(k, v)
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, hr)
	if !noSpec {
		hr2 := httptest.NewRequest(method, "http://127.0.0.1:8080/api/context", strings.NewReader(body))
		for k, v := range header {
			hr2.Header.Set(k, v)
		}
		if ok, errs := e.v.ValidateHttpRequestResponse(hr2, rec.Result()); !ok {
			for _, err := range errs {
				e.t.Errorf("%s -> %d: spec: %s %s", method, rec.Code, err.Message, err.Reason)
				for _, se := range err.SchemaValidationErrors {
					e.t.Errorf("    %s at %s", se.Reason, se.FieldPath)
				}
			}
		}
	}
	return rec
}

var jsonWrite = map[string]string{"Content-Type": "application/json", CSRFHeader: "scalemail-ui"}

const goodContext = `{"name":"Corp","domains":["corp.test"],
 "people":[{"name":"Alice Lab","address":"alice@corp.test","role":"CEO"}],
 "partners":[{"name":"Partner","domains":["partner.test"]}],
 "services":[{"name":"Login","domains":["login.corp.test"],"note":"SSO"}],
 "procedures":[{"topic":"Password reset","text":"IT never asks for passwords by e-mail. SECRET-PROCEDURE-TEXT"}],
 "notes":"", "trusted_domains":["Payroll.test"]}`

func TestContextAPI(t *testing.T) {
	var logs bytes.Buffer
	e := withContext(t, &logs)

	rec := e.do(req{target: "/api/context"})
	st := decode[contextState](t, rec)
	if rec.Code != 200 || st.Source != "config" || st.UpdatedAt != nil || st.Context.Domains[0] != "corp.test" || st.Limits.MaxBytes != 16<<10 {
		t.Fatalf("GET: %d %+v", rec.Code, st)
	}

	rec = e.send("PUT", goodContext, jsonWrite, false)
	st = decode[contextState](t, rec)
	if rec.Code != 200 || st.Source != "edited" || st.UpdatedAt == nil || st.Context.People[0].Name != "Alice Lab" || st.Config.Name != "" ||
		len(st.Context.TrustedDomains) != 1 || st.Context.TrustedDomains[0] != "payroll.test" {
		t.Fatalf("PUT: %d %s", rec.Code, rec.Body)
	}
	if got := decode[contextState](t, e.do(req{target: "/api/context"})); got.Revision != st.Revision {
		t.Errorf("GET after PUT: %+v", got)
	}
	if !strings.Contains(logs.String(), "company context changed") || !strings.Contains(logs.String(), "procedures 0 -> 1") {
		t.Errorf("change not logged: %s", logs.String())
	}
	if strings.Contains(logs.String(), "SECRET-PROCEDURE-TEXT") {
		t.Error("the log carries the procedure text")
	}

	rec = e.send("PUT", `{"name":"x","domains":["192.0.2.1"],"people":[{"name":"","address":"nope","role":""}],"partners":[],"services":[],"procedures":[],"notes":"","trusted_domains":[]}`, jsonWrite, false)
	ve := decode[validationError](t, rec)
	if rec.Code != 400 || len(ve.Problems) != 3 || ve.Problems[0].Field != "domains[0]" {
		t.Errorf("invalid value: %d %s", rec.Code, rec.Body)
	}

	refused := []struct {
		name   string
		body   string
		header map[string]string
		code   int
	}{
		{"no custom header", goodContext, map[string]string{"Content-Type": "application/json"}, 403},
		{"not JSON", goodContext, map[string]string{CSRFHeader: "1", "Content-Type": "text/plain"}, 415},
		{"cross-site", goodContext, map[string]string{"Content-Type": "application/json", CSRFHeader: "1", "Sec-Fetch-Site": "cross-site"}, 403},
		{"other origin", goodContext, map[string]string{"Content-Type": "application/json", CSRFHeader: "1", "Origin": "http://evil.test"}, 403},
		{"unknown field", `{"name":"x","admin":true}`, jsonWrite, 400},
		{"two values", goodContext + goodContext, jsonWrite, 400},
		{"too big", `{"notes":"` + strings.Repeat("a", 40<<10) + `"}`, jsonWrite, 413},
	}
	for _, c := range refused {
		if rec := e.send("PUT", c.body, c.header, true); rec.Code != c.code {
			t.Errorf("%s: %d %s, want %d", c.name, rec.Code, rec.Body, c.code)
		}
	}
	if got := decode[contextState](t, e.do(req{target: "/api/context"})); got.Revision != st.Revision {
		t.Error("a refused request changed the context")
	}

	if rec := e.send("DELETE", "", map[string]string{"Content-Type": "application/json"}, true); rec.Code != 403 {
		t.Errorf("DELETE without the header: %d", rec.Code)
	}
	rec = e.send("DELETE", "", map[string]string{CSRFHeader: "1"}, false)
	if st := decode[contextState](t, rec); rec.Code != 200 || st.Source != "config" || st.Context.Name != "" {
		t.Errorf("DELETE: %d %s", rec.Code, rec.Body)
	}
}

func TestContextAPIWithoutService(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.do(req{target: "/api/context", noSpec: true})
	body, _ := io.ReadAll(rec.Body)
	if rec.Code != http.StatusNotFound {
		t.Errorf("%d %s", rec.Code, body)
	}
}
