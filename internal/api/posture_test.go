package api

import (
	"context"
	"net/netip"
	"strings"
	"testing"
	"time"

	"scalemail/internal/auth"
	"scalemail/internal/config"
	"scalemail/internal/posture"
	"scalemail/internal/posture/reports"
	"scalemail/internal/store"
)

// staticDNS publishes corp.test with DMARC p=none (a warning) and no MX.
type staticDNS struct{}

func (staticDNS) Query(_ context.Context, name string, t uint16) (posture.Response, error) {
	txt := map[string]string{
		"corp.test":            "v=spf1 -all",
		"_dmarc.corp.test":     "v=DMARC1; p=none; rua=mailto:d@corp.test",
		"_smtp._tls.corp.test": "v=TLSRPTv1; rua=mailto:t@corp.test",
	}
	name = strings.TrimSuffix(name, ".")
	if t == posture.TypeTXT && txt[name] != "" {
		return posture.Response{Answer: []posture.RR{{Name: name, Type: t, Text: txt[name]}}}, nil
	}
	if t == posture.TypeMX && name == "corp.test" {
		return posture.Response{Answer: []posture.RR{{Name: name, Type: t, Host: ""}}}, nil
	}
	return posture.Response{}, nil
}

func TestPostureAPI(t *testing.T) {
	var svc *posture.Service
	e := newAuthEnv(t, func(o *Options) {
		var err error
		svc, err = posture.New(posture.Options{
			Settings: config.Posture{}, LocalDomains: []string{"corp.test"}, Store: o.Store.(*store.DB), Resolver: staticDNS{}, ManualEvery: time.Hour,
		})
		if err != nil {
			t.Fatal(err)
		}
		o.Posture = svc
	})
	e.user("op", auth.RoleOperator)
	e.user("obs", auth.RoleObserver)
	op, obs := e.login("op", testPassword), e.login("obs", testPassword)

	if rec := e.send(call{method: "POST", target: "/api/posture/check", cookie: obs}); rec.Code != 403 {
		t.Errorf("observer check: %d", rec.Code)
	}
	if rec := e.send(call{method: "POST", target: "/api/posture/check", cookie: op, body: `{"domain":"evil.test"}`}); rec.Code != 404 {
		t.Errorf("foreign domain: %d", rec.Code)
	}
	if rec := e.send(call{method: "POST", target: "/api/posture/check", cookie: op, body: `{"domain":"corp.test"}`}); rec.Code != 200 {
		t.Fatalf("check: %d %s", rec.Code, rec.Body)
	}
	rec := e.send(call{method: "POST", target: "/api/posture/check", cookie: op})
	if rec.Code != 429 || rec.Header().Get("Retry-After") == "" {
		t.Errorf("rate limit: %d %v", rec.Code, rec.Header())
	}

	rec = e.send(call{target: "/api/posture", cookie: obs})
	ov := decode[posture.Overview](t, rec)
	if rec.Code != 200 || len(ov.Domains) != 1 || ov.Domains[0].Status != posture.StatusWarn {
		t.Fatalf("overview %d %+v", rec.Code, ov)
	}
	rec = e.send(call{target: "/api/posture/corp.test", cookie: obs})
	d := decode[posture.DomainDetail](t, rec)
	if rec.Code != 200 || len(d.Checks) == 0 || len(d.Changes) == 0 {
		t.Fatalf("domain %d", rec.Code)
	}
	if rec := e.send(call{target: "/api/posture/evil.test", cookie: obs}); rec.Code != 404 {
		t.Errorf("unknown domain: %d", rec.Code)
	}

	rec = e.send(call{target: "/api/stats/problems?since=1h", cookie: obs})
	pr := decode[problems](t, rec)
	if len(pr.Posture) != 1 || pr.Posture[0].Code != "dmarc.policy_none" {
		t.Errorf("problems %+v", pr.Posture)
	}

	svc.SubmitReport(reports.Found{DMARC: &reports.DMARC{
		OrgName: "<b>Reporter</b>", ReportID: "r1", Domain: "corp.test", P: "none", Pct: 100,
		Begin: time.Now().Add(-48 * time.Hour), End: time.Now().Add(-24 * time.Hour),
		Records: []reports.DMARCRow{{SourceIP: netip.MustParseAddr("192.0.2.1"), Count: 3, Disposition: "none", DKIM: "fail", SPF: "fail"}},
	}}, posture.ReportMeta{MessageID: "M1", DMARCResult: "fail", ReceivedAt: time.Now()})
	svc.FlushReports(context.Background())
	rec = e.send(call{target: "/api/posture/corp.test/reports?since=7d&source=192.0.2.1", cookie: obs})
	rv := decode[posture.ReportsView](t, rec)
	if rec.Code != 200 || rv.DMARC.Messages != 3 || rv.DMARC.Fail != 3 || len(rv.DMARC.SourceRecords) != 1 || rv.DMARC.List[0].Org != "<b>Reporter</b>" {
		t.Fatalf("reports %d %+v", rec.Code, rv.DMARC)
	}
	if rec := e.send(call{target: "/api/posture/corp.test/reports?since=1y", cookie: obs, noSpec: true}); rec.Code != 400 {
		t.Errorf("bad window: %d", rec.Code)
	}
	rec = e.send(call{target: "/api/posture/corp.test/reports/" + rv.DMARC.List[0].ID, cookie: obs})
	if rd := decode[posture.ReportDetail](t, rec); rec.Code != 200 || len(rd.Records) != 1 {
		t.Errorf("report %d", rec.Code)
	}
	if rec := e.send(call{target: "/api/posture/corp.test/reports/dmarc-999", cookie: obs}); rec.Code != 404 {
		t.Errorf("missing report: %d", rec.Code)
	}

	// The check is in the audit log.
	entries, _ := e.svc.ListAudit(context.Background(), store.AuditFilter{Limit: 10})
	found := false
	for _, a := range entries.Items {
		if a.Action == auth.ActionPostureCheck && a.User == "op" && a.Target == "corp.test" {
			found = true
		}
	}
	if !found {
		t.Error("check not audited")
	}
}

func TestPostureOff(t *testing.T) {
	e := newEnv(t, nil)
	if rec := e.do(req{target: "/api/posture"}); rec.Code != 404 {
		t.Errorf("%d", rec.Code)
	}
}
