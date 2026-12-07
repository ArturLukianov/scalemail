package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"testing/fstest"
	"time"

	"github.com/pb33f/libopenapi"
	validator "github.com/pb33f/libopenapi-validator"
	vconfig "github.com/pb33f/libopenapi-validator/config"

	"scalemail/internal/config"
	"scalemail/internal/core"
	"scalemail/internal/quarantine"
	"scalemail/internal/quarantine/quarantinetest"
	"scalemail/internal/store"
)

const testConfig = `
policy:
  thresholds: {tag: 5, quarantine: 10, reject: 20}
  local_domains: [corp.test]
plugins:
  - {name: heuristics, type: builtin, builtin: heuristics, phase: cheap}
  - {name: llm, type: grpc, address: plugin-llm:9000, phase: expensive, timeout: 20s, when: "score >= 3", max_score: 10}
  - {name: idn, type: builtin, builtin: normalize-idn, phase: normalize, enabled: false}
`

type fakeFeeds []FeedStatus

func (f fakeFeeds) FeedStatus(context.Context) []FeedStatus { return f }

type fakePlugins []PluginStatus

func (f fakePlugins) PluginStatus(context.Context) []PluginStatus { return f }

type env struct {
	t     *testing.T
	h     http.Handler
	db    *store.DB
	q     *quarantine.Q
	smtpd *quarantinetest.Server
	v     validator.Validator
}

func loadValidator(t *testing.T, opts ...vconfig.Option) validator.Validator {
	t.Helper()
	spec, err := os.ReadFile("../../api/openapi.yaml")
	if err != nil {
		t.Fatal(err)
	}
	doc, err := libopenapi.NewDocument(spec)
	if err != nil {
		t.Fatal(err)
	}
	v, errs := validator.NewValidator(doc, opts...)
	if len(errs) > 0 {
		t.Fatal(errs)
	}
	return v
}

func newEnv(t *testing.T, mod func(*Options)) *env {
	t.Helper()
	dir := t.TempDir()
	db, err := store.Open(context.Background(), "sqlite", filepath.Join(dir, "db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	smtpd := quarantinetest.Start(t)
	q, err := quarantine.New(quarantine.Options{Dir: filepath.Join(dir, "q"), Reinject: smtpd.Addr, Store: db})
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Parse([]byte(testConfig))
	if err != nil {
		t.Fatal(err)
	}
	healthy := true
	opts := Options{
		Store: db, Quarantine: q, Config: cfg,
		Plugins: fakePlugins{
			{Name: "heuristics", Version: "1.2.0", Rules: []core.RuleInfo{
				{ID: "HEUR-B", Description: "second", DefaultSeverity: core.SeverityWarning},
				{ID: "HEUR-A", Description: "first", DefaultSeverity: core.SeverityError},
			}},
			{Name: "llm", Version: "0.3.0", Healthy: &healthy, Rules: []core.RuleInfo{{ID: "LLM-PHISHING"}}},
		},
	}
	if mod != nil {
		mod(&opts)
	}
	e := &env{t: t, h: New(opts), db: db, q: q, smtpd: smtpd, v: loadValidator(t, specOpts(opts)...)}
	e.fixtures()
	return e
}

var base = time.Now().Add(-30 * time.Minute).UTC().Truncate(time.Second)

func (e *env) fixtures() {
	ctx := context.Background()
	results := []*core.Result{
		{
			Message: &core.Message{
				ID: "m1", QueueID: "4XyZ", ReceivedAt: base, Direction: core.Inbound,
				Envelope: core.Envelope{ClientIP: "10.77.0.66", Helo: "evil.test", MailFrom: "x@evil.test", RcptTo: []string{"alice@corp.test"}, TLS: true},
				Raw:      []byte("From: \"<script>alert(1)</script>\" <x@evil.test>\r\nSubject: Pay now\r\n\r\nbody text\r\n"),
				Artifacts: []core.Artifact{
					{ID: "a1", Type: core.ArtifactURL, Value: "http://evil.test/x", Source: "urls", Location: "body.plain", Attrs: map[string]string{"text": "bank"}},
				},
				Findings: []core.Finding{
					{RuleID: "HEUR-A", Plugin: "heuristics", Severity: core.SeverityError, Title: "<b>t</b>", Evidence: "e", ArtifactIDs: []string{"a1"}},
					{RuleID: "IOC-URL-MATCH", Plugin: "ioc", Severity: core.SeverityCritical, Score: 8, Title: "feed", Action: core.ActionQuarantine},
				},
				Annotations: map[string]string{"auth.spf": "fail"},
			},
			Verdict: core.Verdict{Disposition: core.Quarantine, Score: 12, Reason: "threshold quarantine"},
			Runs: []core.PluginRun{
				{Plugin: "heuristics", Phase: core.PhaseCheap, Started: base, Duration: 3 * time.Millisecond, Findings: 1, Score: 4},
				{Plugin: "llm", Phase: core.PhaseExpensive, Started: base.Add(3 * time.Millisecond), Duration: time.Second,
					Metrics: map[string]float64{"tokens_in": 1000, "tokens_out": 50, "cost_usd": 0.002}},
				{Plugin: "idn", Phase: core.PhaseNormalize, Skipped: "disabled"},
			},
		},
		{
			Message: &core.Message{ID: "m2", ReceivedAt: base.Add(time.Minute), Direction: core.Outbound,
				Envelope: core.Envelope{MailFrom: "", RcptTo: []string{"dave@partner.test"}, AuthUser: "bob"},
				Raw:      []byte("Subject: Lunch\r\n\r\nhi\r\n")},
			Verdict: core.Verdict{Disposition: core.Accept},
		},
		{
			Message: &core.Message{ID: "m3", ReceivedAt: base.Add(2 * time.Minute), Direction: core.Inbound,
				Envelope: core.Envelope{MailFrom: "p@partner.test", RcptTo: []string{"bob@corp.test", "carol@corp.test"}},
				Raw:      []byte("Subject: Invoice\r\n\r\nsee attached\r\n"),
				Findings: []core.Finding{{RuleID: "HEUR-A", Plugin: "heuristics", Severity: core.SeverityError}}},
			Verdict: core.Verdict{Disposition: core.Quarantine, Score: 10},
		},
	}
	for _, r := range results {
		if r.Verdict.Disposition == core.Quarantine {
			if err := e.q.Hold(ctx, r.Message); err != nil {
				e.t.Fatal(err)
			}
		}
		if err := e.db.Record(ctx, r); err != nil {
			e.t.Fatal(err)
		}
	}
}

type req struct {
	method, target string
	header         map[string]string
	// noSpec skips validation for statuses the specification does not list
	// (400, 403), which are checked by hand.
	noSpec bool
}

func (e *env) do(r req) *httptest.ResponseRecorder {
	e.t.Helper()
	if r.method == "" {
		r.method = http.MethodGet
	}
	hr := httptest.NewRequest(r.method, "http://127.0.0.1:8080"+r.target, nil)
	for k, v := range r.header {
		hr.Header.Set(k, v)
	}
	if hr.Header.Get("Host") != "" {
		hr.Host = hr.Header.Get("Host")
	}
	rec := httptest.NewRecorder()
	e.h.ServeHTTP(rec, hr)
	if strings.HasPrefix(r.target, "/api/") && !r.noSpec {
		resp := rec.Result()
		ok, errs := e.v.ValidateHttpRequestResponse(hr, resp)
		if !ok {
			for _, err := range errs {
				e.t.Errorf("%s %s -> %d: spec: %s %s", r.method, r.target, rec.Code, err.Message, err.Reason)
				for _, se := range err.SchemaValidationErrors {
					e.t.Errorf("    %s at %s", se.Reason, se.FieldPath)
				}
			}
		}
	}
	return rec
}

// post sends a state-changing request the way the front end does.
func (e *env) post(method, target string) *httptest.ResponseRecorder {
	e.t.Helper()
	return e.do(req{method: method, target: target, header: map[string]string{CSRFHeader: "scalemail"}})
}

func decode[T any](t *testing.T, rec *httptest.ResponseRecorder) T {
	t.Helper()
	var v T
	if err := json.Unmarshal(rec.Body.Bytes(), &v); err != nil {
		t.Fatalf("decode %q: %v", rec.Body.String(), err)
	}
	return v
}

func ids(t *testing.T, rec *httptest.ResponseRecorder) string {
	t.Helper()
	p := decode[messagePage](t, rec)
	var out []string
	for _, m := range p.Items {
		out = append(out, m.ID)
	}
	return strings.Join(out, ",")
}

func TestListMessages(t *testing.T) {
	e := newEnv(t, nil)
	tests := []struct{ query, want string }{
		{"", "m3,m2,m1"},
		{"?disposition=quarantine", "m3,m1"},
		{"?direction=outbound", "m2"},
		{"?state=held", "m3,m1"},
		{"?state=none", "m2"},
		{"?state=released", ""},
		{"?rule=HEUR-A", "m3,m1"},
		{"?rule=IOC-URL-MATCH&min_score=11", "m1"},
		{"?q=PARTNER.TEST", "m3,m2"},
		{"?q=pay", "m1"},
		{"?min_score=10", "m3,m1"},
	}
	for _, tt := range tests {
		rec := e.do(req{target: "/api/messages" + tt.query})
		if rec.Code != 200 {
			t.Errorf("%s: %d %s", tt.query, rec.Code, rec.Body)
			continue
		}
		if got := ids(t, rec); got != tt.want {
			t.Errorf("%s: got %q, want %q", tt.query, got, tt.want)
		}
	}

	var all []string
	target := "/api/messages?limit=2"
	for range 5 {
		p := decode[messagePage](t, e.do(req{target: target}))
		for _, m := range p.Items {
			all = append(all, m.ID)
		}
		if p.NextCursor == "" {
			break
		}
		target = "/api/messages?limit=2&cursor=" + p.NextCursor
	}
	if strings.Join(all, ",") != "m3,m2,m1" {
		t.Errorf("paging: %v", all)
	}

	p := decode[messagePage](t, e.do(req{target: "/api/messages?rule=HEUR-A&limit=1"}))
	if p.Items[0].State != "held" || p.Items[0].TopSeverity != "error" || len(p.Items[0].RcptTo) != 2 {
		t.Errorf("summary %+v", p.Items[0])
	}

	for _, q := range []string{"disposition=nope", "direction=up", "state=x", "limit=0", "limit=201", "limit=x", "min_score=1.5", "cursor=%21%21", "q=" + strings.Repeat("a", 300)} {
		rec := e.do(req{target: "/api/messages?" + q, noSpec: true})
		if rec.Code != http.StatusBadRequest || !strings.Contains(rec.Body.String(), `"error"`) {
			t.Errorf("%s: %d %s", q, rec.Code, rec.Body)
		}
	}
}

func TestGetMessage(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.do(req{target: "/api/messages/m1"})
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	d := decode[messageDetail](t, rec)
	if d.HeaderFrom != `"<script>alert(1)</script>" <x@evil.test>` || d.Score != 12 || d.State != "held" {
		t.Errorf("detail %+v", d.messageSummary)
	}
	if len(d.Findings) != 2 || d.Findings[0].Score != 4 || d.Findings[1].Action != "quarantine" ||
		len(d.Artifacts) != 1 || d.Artifacts[0].ID != "a1" || len(d.Runs) != 3 || d.Runs[1].Metrics["tokens_in"] != 1000 {
		t.Errorf("children %+v", d)
	}
	if d.Envelope.ClientIP != "10.77.0.66" || !d.Envelope.TLS || d.BodyText != "body text\r\n" || d.Annotations["auth.spf"] != "fail" {
		t.Errorf("envelope/body %+v %q", d.Envelope, d.BodyText)
	}
	// JSON escapes markup; the content type is never HTML.
	if strings.Contains(rec.Body.String(), "<script>") || rec.Header().Get("Content-Type") != "application/json" {
		t.Errorf("unescaped markup or wrong type")
	}

	if rec := e.do(req{target: "/api/messages/m2"}); rec.Code != 200 {
		t.Errorf("m2: %d", rec.Code)
	}
	rec = e.do(req{target: "/api/messages/nope"})
	if rec.Code != 404 || decode[map[string]string](t, rec)["error"] == "" {
		t.Errorf("404: %d %s", rec.Code, rec.Body)
	}
}

func TestRaw(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.do(req{target: "/api/messages/m1/raw"})
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	h := rec.Header()
	if h.Get("Content-Type") != "message/rfc822" || h.Get("Content-Disposition") != `attachment; filename="m1.eml"` ||
		h.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers %v", h)
	}
	if !strings.HasPrefix(rec.Body.String(), "From: \"<script>") {
		t.Errorf("body %q", rec.Body)
	}
	for _, id := range []string{"m2", "nope", "..%2F..%2Fetc%2Fpasswd"} {
		if rec := e.do(req{target: "/api/messages/" + id + "/raw"}); rec.Code != 404 {
			t.Errorf("%s: %d", id, rec.Code)
		}
	}
}

func TestRelease(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.post("POST", "/api/messages/m1/release")
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if s := decode[messageSummary](t, rec); s.State != "released" {
		t.Errorf("state %s", s.State)
	}
	ds := e.smtpd.Deliveries()
	if len(ds) != 1 || ds[0].From != "x@evil.test" || ds[0].To[0] != "alice@corp.test" {
		t.Fatalf("deliveries %+v", ds)
	}
	// A second click succeeds and does not deliver again.
	if rec := e.post("POST", "/api/messages/m1/release"); rec.Code != 200 || len(e.smtpd.Deliveries()) != 1 {
		t.Errorf("second release: %d, %d deliveries", rec.Code, len(e.smtpd.Deliveries()))
	}
	if rec := e.post("POST", "/api/messages/m2/release"); rec.Code != 409 {
		t.Errorf("not quarantined: %d", rec.Code)
	}
	if rec := e.post("POST", "/api/messages/nope/release"); rec.Code != 404 {
		t.Errorf("unknown: %d", rec.Code)
	}
	if rec := e.post("DELETE", "/api/messages/m3"); rec.Code != 204 {
		t.Fatalf("delete: %d", rec.Code)
	}
	if rec := e.post("POST", "/api/messages/m3/release"); rec.Code != 409 {
		t.Errorf("release deleted: %d %s", rec.Code, rec.Body)
	}
}

func TestReleaseBadGateway(t *testing.T) {
	e := newEnv(t, nil)
	e.smtpd.RejectRcpt = "alice@corp.test"
	rec := e.post("POST", "/api/messages/m1/release")
	if rec.Code != 502 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	p := decode[messagePage](t, e.do(req{target: "/api/messages?state=held"}))
	if len(p.Items) != 2 {
		t.Errorf("message no longer held after failed release")
	}
}

func TestDelete(t *testing.T) {
	e := newEnv(t, nil)
	if rec := e.post("DELETE", "/api/messages/m1"); rec.Code != 204 || rec.Body.Len() != 0 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	if rec := e.post("DELETE", "/api/messages/m1"); rec.Code != 204 {
		t.Errorf("second delete: %d", rec.Code)
	}
	if rec := e.do(req{target: "/api/messages/m1/raw"}); rec.Code != 404 {
		t.Errorf("raw after delete: %d", rec.Code)
	}
	if d := decode[messageDetail](t, e.do(req{target: "/api/messages/m1"})); d.State != "deleted" {
		t.Errorf("state %s", d.State)
	}
	if rec := e.post("DELETE", "/api/messages/m2"); rec.Code != 409 {
		t.Errorf("not quarantined: %d", rec.Code)
	}
	if rec := e.post("DELETE", "/api/messages/nope"); rec.Code != 404 {
		t.Errorf("unknown: %d", rec.Code)
	}
	if len(e.smtpd.Deliveries()) != 0 {
		t.Error("delete delivered mail")
	}
}

func TestCrossSiteProtection(t *testing.T) {
	e := newEnv(t, nil)
	refused := []map[string]string{
		{},                             // a plain form post
		{"Content-Type": "text/plain"}, // a no-preflight fetch
		{"Content-Type": "application/x-www-form-urlencoded"},
		{CSRFHeader: "1", "Sec-Fetch-Site": "cross-site"},
		{CSRFHeader: "1", "Sec-Fetch-Site": "same-site"},
		{CSRFHeader: "1", "Origin": "http://evil.test"},
		{CSRFHeader: "1", "Origin": "null"},
		{CSRFHeader: "1", "Host": "evil.test"}, // DNS rebinding
	}
	for _, h := range refused {
		rec := e.do(req{method: "DELETE", target: "/api/messages/m1", header: h, noSpec: true})
		if rec.Code != http.StatusForbidden {
			t.Errorf("%v: %d", h, rec.Code)
		}
	}
	if s, _ := e.db.GetQuarantine(context.Background(), "m1"); s.State != "held" {
		t.Fatalf("refused request changed state: %s", s.State)
	}
	if rec := e.do(req{target: "/api/messages", header: map[string]string{"Host": "rebind.evil.test:8080"}, noSpec: true}); rec.Code != 403 {
		t.Errorf("read through rebinding: %d", rec.Code)
	}
	allowed := []map[string]string{
		{"Content-Type": "application/json"},
		{"Content-Type": "application/json; charset=utf-8", "Origin": "http://127.0.0.1:8080", "Sec-Fetch-Site": "same-origin"},
		{CSRFHeader: "XMLHttpRequest", "Host": "localhost:8080", "Origin": "http://localhost:8080"},
		{CSRFHeader: "1", "Host": "[::1]:8080"},
	}
	for _, h := range allowed {
		rec := e.do(req{method: "POST", target: "/api/messages/m3/release", header: h})
		if rec.Code != 200 {
			t.Errorf("%v: %d %s", h, rec.Code, rec.Body)
		}
	}

	rec := e.do(req{method: "OPTIONS", target: "/api/messages/m1", header: map[string]string{
		"Origin": "http://evil.test", "Access-Control-Request-Method": "DELETE"}, noSpec: true})
	if rec.Header().Get("Access-Control-Allow-Origin") != "" || rec.Header().Get("Access-Control-Allow-Methods") != "" {
		t.Errorf("CORS headers sent: %v", rec.Header())
	}

	e2 := newEnv(t, func(o *Options) { o.AllowedHosts = []string{"scalemail.example"} })
	if rec := e2.do(req{target: "/api/config", header: map[string]string{"Host": "scalemail.example"}}); rec.Code != 200 {
		t.Errorf("allowed host: %d", rec.Code)
	}
}

func TestSecurityHeaders(t *testing.T) {
	e := newEnv(t, nil)
	for _, target := range []string{"/api/messages", "/api/nope", "/", "/messages/m1"} {
		rec := e.do(req{target: target, noSpec: true})
		h := rec.Header()
		if h.Get("X-Content-Type-Options") != "nosniff" || !strings.Contains(h.Get("Content-Security-Policy"), "frame-ancestors 'none'") {
			t.Errorf("%s: %v", target, h)
		}
		if strings.Contains(h.Get("Content-Security-Policy"), "unsafe") {
			t.Errorf("%s: weak CSP", target)
		}
	}
	rec := e.do(req{target: "/api/nope", noSpec: true})
	if rec.Code != 404 || rec.Header().Get("Content-Type") != "application/json" {
		t.Errorf("unknown API path: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
}

func TestOverview(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.do(req{target: "/api/stats/overview"})
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	o := decode[overview](t, rec)
	if o.Total != 3 || o.ByDisposition["quarantine"] != 2 || o.ByDirection["outbound"] != 1 || o.QuarantineHeld != 2 ||
		o.LLMCalls != 1 || o.LLMCostUSD != 0.002 || len(o.Series) != 25 || o.TopRules[0].RuleID != "HEUR-A" {
		t.Errorf("overview %+v", o)
	}
	for _, since := range []string{"1h", "7d", "30d"} {
		if rec := e.do(req{target: "/api/stats/overview?since=" + since}); rec.Code != 200 {
			t.Errorf("%s: %d", since, rec.Code)
		}
	}
	if rec := e.do(req{target: "/api/stats/overview?since=2w", noSpec: true}); rec.Code != 400 {
		t.Errorf("bad since: %d", rec.Code)
	}
}

func TestPluginStats(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.do(req{target: "/api/stats/plugins?since=7d"})
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	got := decode[items[pluginStats]](t, rec).Items
	if len(got) != 3 || got[0].Plugin != "heuristics" || got[1].Plugin != "llm" || got[2].Plugin != "idn" {
		t.Fatalf("items %+v", got)
	}
	h, l, i := got[0], got[1], got[2]
	if h.Version != "1.2.0" || h.Healthy != nil || h.Runs != 1 || h.Findings != 1 || h.ScoreTotal != 4 || h.P50 != 3 || h.Type != "builtin" {
		t.Errorf("heuristics %+v", h)
	}
	if l.Type != "grpc" || l.Healthy == nil || !*l.Healthy || l.MetricsSum["cost_usd"] != 0.002 || l.P95 != 1000 {
		t.Errorf("llm %+v", l)
	}
	if i.Enabled || i.Skipped != 1 || i.Runs != 0 {
		t.Errorf("idn %+v", i)
	}
	if rec := e.do(req{target: "/api/stats/plugins?since=x", noSpec: true}); rec.Code != 400 {
		t.Errorf("bad since: %d", rec.Code)
	}
}

func TestRules(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.do(req{target: "/api/rules"})
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	got := decode[items[rule]](t, rec).Items
	var names []string
	for _, r := range got {
		names = append(names, r.Plugin+"/"+r.ID)
	}
	if strings.Join(names, ",") != "heuristics/HEUR-A,heuristics/HEUR-B,llm/LLM-PHISHING,ioc/IOC-URL-MATCH" {
		t.Fatalf("rules %v", names)
	}
	a := got[0]
	if a.Count != 2 || a.Description != "first" || a.DefaultSeverity != "error" || a.LastSeen == nil ||
		!a.LastSeen.Equal(base.Add(2*time.Minute)) {
		t.Errorf("HEUR-A %+v", a)
	}
	if got[1].Count != 0 || got[1].LastSeen != nil || got[2].DefaultSeverity != "" || got[3].Count != 1 {
		t.Errorf("others %+v", got[1:])
	}

	// Without a plugin provider the rules that fired are still listed.
	e2 := newEnv(t, func(o *Options) { o.Plugins = nil })
	if got := decode[items[rule]](t, e2.do(req{target: "/api/rules?since=30d"})).Items; len(got) != 2 {
		t.Errorf("without provider: %+v", got)
	}
}

func TestFeeds(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.do(req{target: "/api/feeds"})
	if rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != `{"items":[]}` {
		t.Errorf("no provider: %d %s", rec.Code, rec.Body)
	}
	ok := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	e2 := newEnv(t, func(o *Options) {
		o.Feeds = fakeFeeds{
			{Name: "urlhaus", URL: "https://urlhaus.abuse.ch/downloads/text/", Indicators: 1200, LastSuccess: ok, Matches: 3},
			{Name: "lab", Indicators: 0, LastError: "open lab/feed.txt: no such file"},
		}
	})
	got := decode[items[feed]](t, e2.do(req{target: "/api/feeds"})).Items
	if len(got) != 2 || got[0].LastSuccess == nil || !got[0].LastSuccess.Equal(ok) || got[1].LastSuccess != nil || got[1].LastError == "" {
		t.Errorf("feeds %+v", got)
	}
}

func TestPolicy(t *testing.T) {
	e := newEnv(t, nil)
	rec := e.do(req{target: "/api/config"})
	if rec.Code != 200 {
		t.Fatalf("%d %s", rec.Code, rec.Body)
	}
	p := decode[policyView](t, rec)
	if p.Thresholds.Quarantine != 10 || p.LocalDomains[0] != "corp.test" || len(p.Plugins) != 3 {
		t.Errorf("policy %+v", p)
	}
	llm := p.Plugins[1]
	if llm.TimeoutMs != 20000 || llm.When != "score >= 3" || llm.MaxScore != 10 || llm.OnError != "ignore" || p.Plugins[2].Enabled {
		t.Errorf("plugins %+v", p.Plugins)
	}
	if strings.Contains(rec.Body.String(), "plugin-llm:9000") {
		t.Error("policy leaks the plugin address")
	}
}

func TestUI(t *testing.T) {
	e := newEnv(t, nil)
	for _, target := range []string{"/", "/messages/m1", "/quarantine"} {
		rec := e.do(req{target: target})
		if rec.Code != 200 || !strings.Contains(rec.Body.String(), "<title>Scalemail</title>") ||
			!strings.HasPrefix(rec.Header().Get("Content-Type"), "text/html") {
			t.Errorf("%s: %d %s", target, rec.Code, rec.Header().Get("Content-Type"))
		}
	}
	if rec := e.do(req{target: "/style.css"}); rec.Code != 200 || !strings.HasPrefix(rec.Header().Get("Content-Type"), "text/css") {
		t.Errorf("css: %d %s", rec.Code, rec.Header().Get("Content-Type"))
	}
	if rec := e.do(req{target: "/assets/missing.js"}); rec.Code != 404 {
		t.Errorf("missing asset: %d", rec.Code)
	}

	ui := fstest.MapFS{
		"index.html":        {Data: []byte("<!doctype html><title>app</title>")},
		"assets/app-1a2.js": {Data: []byte("console.log(1)")},
	}
	e2 := newEnv(t, func(o *Options) { o.UI = ui })
	if rec := e2.do(req{target: "/assets/app-1a2.js"}); rec.Code != 200 || rec.Body.String() != "console.log(1)" {
		t.Errorf("asset: %d", rec.Code)
	}
	if rec := e2.do(req{target: "/assets"}); rec.Code != 200 || !strings.Contains(rec.Body.String(), "app</title>") {
		t.Errorf("directory must not be listed: %d %s", rec.Code, rec.Body)
	}
	if rec := e2.do(req{target: "/index.html"}); rec.Code != 200 {
		t.Errorf("index.html: %d", rec.Code)
	}
	if rec := e2.do(req{method: "POST", target: "/", header: map[string]string{CSRFHeader: "1"}}); rec.Code != 405 {
		t.Errorf("POST /: %d", rec.Code)
	}
}

// The validator must reject what the specification forbids, or the checks in
// do() prove nothing.
func TestValidatorRejects(t *testing.T) {
	v := loadValidator(t)
	cases := []struct{ path, body string }{
		{"/api/messages", `{"items":[{"id":1}]}`},
		{"/api/messages", `{}`},
		{"/api/messages/m1", `{"id":"m1"}`},
		{"/api/feeds", `{"items":[{"name":"x","indicators":"many"}]}`},
		{"/api/stats/overview", `{"total":1}`},
	}
	for _, c := range cases {
		hr := httptest.NewRequest("GET", "http://127.0.0.1:8080"+c.path, nil)
		rec := httptest.NewRecorder()
		rec.Header().Set("Content-Type", "application/json")
		rec.WriteHeader(200)
		rec.WriteString(c.body)
		if ok, _ := v.ValidateHttpResponse(hr, rec.Result()); ok {
			t.Errorf("%s %s passed validation", c.path, c.body)
		}
	}
}
