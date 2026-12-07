package posture

import (
	"context"
	"errors"
	"net/netip"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"scalemail/internal/config"
	"scalemail/internal/posture/reports"
	"scalemail/internal/store"
)

func openDB(t *testing.T) *store.DB {
	t.Helper()
	db, err := store.Open(context.Background(), "sqlite", filepath.Join(t.TempDir(), "db"), nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

// labDNS publishes a healthy ex.test without MX hosts to connect to.
func labDNS() *fakeDNS {
	f := newFake()
	f.txt("ex.test", "v=spf1 ip4:192.0.2.10 -all")
	f.txt("_dmarc.ex.test", "v=DMARC1; p=reject; rua=mailto:dmarc@ex.test")
	f.txt("_smtp._tls.ex.test", "v=TLSRPTv1; rua=mailto:tlsrpt@ex.test")
	f.ptr("192.0.2.10", "mail.ex.test").a("mail.ex.test", "192.0.2.10")
	f.mx("ex.test", 0, "") // null MX: no TLS probes in this test
	return f
}

func newService(t *testing.T, f *fakeDNS, db *store.DB) *Service {
	t.Helper()
	s, err := New(Options{
		Settings:     config.Posture{OutboundIPs: []string{"192.0.2.10"}, Reports: config.PostureReports{Addresses: []string{"dmarc@ex.test"}}},
		LocalDomains: []string{"ex.test"},
		Domains:      func() []string { return []string{"EX.test", "second.test"} },
		Store:        db, Resolver: f, ManualEvery: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	return s
}

func TestServiceRunsAndKeepsHistory(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	f := labDNS()
	s := newService(t, f, db)
	if got := s.OwnDomains(); strings.Join(got, ",") != "ex.test,second.test" {
		t.Fatalf("domains %v", got)
	}
	done, err := s.CheckNow(ctx, "ex.test", 10*time.Second)
	if err != nil || !done {
		t.Fatalf("check: %v %v", done, err)
	}
	// Manual runs are rate-limited; unknown domains refused.
	if _, err := s.CheckNow(ctx, "ex.test", time.Second); !errors.Is(err, ErrRateLimited) {
		t.Errorf("second run: %v", err)
	}
	if _, err := s.CheckNow(ctx, "evil.test", time.Second); !errors.Is(err, ErrUnknown) {
		t.Errorf("unknown: %v", err)
	}
	d, err := s.Domain(ctx, "ex.test")
	if err != nil {
		t.Fatal(err)
	}
	if d.Status != StatusOK {
		for _, c := range d.Checks {
			t.Logf("%s/%s %s %s %s", c.Family, c.Name, c.Target, c.Status, c.Code)
		}
		t.Fatalf("status %s", d.Status)
	}
	var fams []string
	for _, fv := range d.Families {
		fams = append(fams, fv.Family)
	}
	if strings.Join(fams, ",") != "spf,dkim,dmarc,mx,tls_rpt,ptr" {
		t.Errorf("families %v", fams)
	}
	if len(d.Changes) == 0 || len(d.Timeline) != 1 {
		t.Errorf("changes %d timeline %v", len(d.Changes), d.Timeline)
	}
	pr, _ := s.Problems(ctx)
	if len(pr) != 0 {
		t.Errorf("problems %+v", pr)
	}

	// Break DMARC: the next run records the change and a problem.
	f.rr[fk("_dmarc.ex.test", TypeTXT)] = []RR{{Type: TypeTXT, Text: "v=DMARC1; p=none; rua=mailto:dmarc@ex.test"}}
	f.rr[fk("ex.test", TypeTXT)] = append(f.rr[fk("ex.test", TypeTXT)], RR{Type: TypeTXT, Text: "v=spf1 -all"})
	s.runDomains(ctx, []string{"ex.test"}, false)
	pr, _ = s.Problems(ctx)
	codes := map[string]Status{}
	for _, p := range pr {
		codes[p.Code] = p.Status
	}
	if codes["dmarc.policy_none"] != StatusWarn || codes["spf.multiple"] != StatusFail || pr[0].Status != StatusFail {
		t.Errorf("problems %+v", pr)
	}
	d, _ = s.Domain(ctx, "ex.test")
	if d.Status != StatusFail {
		t.Errorf("status %s", d.Status)
	}
	var sawChange bool
	for _, ch := range d.Changes {
		if ch.Key == "dmarc/policy/ex.test" && ch.From == "ok" && ch.To == "warn" {
			sawChange = true
		}
	}
	if !sawChange {
		t.Errorf("changes %+v", d.Changes)
	}
	// SPF sub-checks that need a single record went away with the second
	// record; their removal is a change too.
	ov, err := s.Overview(ctx)
	if err != nil || len(ov.Domains) != 2 || ov.Domains[0].Status != StatusFail || ov.Domains[1].Status != StatusUnknown {
		t.Errorf("overview %+v %v", ov, err)
	}
	// Restored: back to ok, and the problem is gone.
	f2 := labDNS()
	f.rr = f2.rr
	s.runDomains(ctx, []string{"ex.test"}, false)
	pr, _ = s.Problems(ctx)
	if len(pr) != 0 {
		t.Errorf("problems after restore %+v", pr)
	}
	d, _ = s.Domain(ctx, "ex.test")
	for _, c := range d.Checks {
		if c.Key() == "dmarc/policy/ex.test" && !c.Since.After(c.CheckedAt.Add(-time.Second)) {
			t.Errorf("since not updated: %v %v", c.Since, c.CheckedAt)
		}
	}
}

func dmarcReport(id string, domain string) reports.Found {
	return reports.Found{DMARC: &reports.DMARC{
		OrgName: "Partner Test GmbH", ReportID: id, Domain: domain, P: "reject", Pct: 100,
		Begin: time.Now().Add(-48 * time.Hour).UTC(), End: time.Now().Add(-24 * time.Hour).UTC(),
		Records: []reports.DMARCRow{
			{SourceIP: netip.MustParseAddr("192.0.2.10"), Count: 40, Disposition: "none", DKIM: "pass", SPF: "pass", HeaderFrom: domain,
				DKIMAuth: []reports.AuthResult{{Domain: domain, Selector: "lab", Result: "pass"}}},
			{SourceIP: netip.MustParseAddr("198.51.100.7"), Count: 5, Disposition: "reject", DKIM: "fail", SPF: "fail", HeaderFrom: domain},
			{SourceIP: netip.MustParseAddr("198.51.100.7"), Count: 2, Disposition: "quarantine", DKIM: "fail", SPF: "fail", HeaderFrom: domain},
		},
	}}
}

func TestReportsStoredAndAggregated(t *testing.T) {
	ctx := context.Background()
	db := openDB(t)
	f := labDNS()
	f.ptr("198.51.100.7", "host.evil.test")
	s := newService(t, f, db)
	meta := ReportMeta{MessageID: "M1", FromDomain: "partner.test", DMARCResult: "pass", ReceivedAt: time.Now()}
	if s.ReportDomain(dmarcReport("r1", "ex.test")) != "ex.test" || s.ReportDomain(dmarcReport("r1", "other.example")) != "" {
		t.Error("ReportDomain")
	}
	s.SubmitReport(dmarcReport("r1", "ex.test"), meta)
	s.SubmitReport(dmarcReport("r1", "ex.test"), meta) // duplicate: org + id
	s.SubmitReport(dmarcReport("r2", "other.example"), meta)
	forged := meta
	forged.DMARCResult, forged.MessageID = "fail", "M2"
	s.SubmitReport(dmarcReport("r3", "ex.test"), forged)
	s.SubmitReport(reports.Found{TLS: &reports.TLS{
		OrgName: "Partner Test GmbH", ReportID: "t1", Begin: time.Now().Add(-48 * time.Hour), End: time.Now().Add(-24 * time.Hour),
		Policies: []reports.TLSPolicy{
			{Type: "sts", Domain: "ex.test", Success: 100, Failure: 3, Failures: []reports.TLSFailure{
				{ResultType: "certificate-expired", SendingIP: "192.0.2.50", ReceivingMX: "mail.ex.test", Count: 2},
				{ResultType: "starttls-not-supported", SendingIP: "192.0.2.50", ReceivingMX: "mail.ex.test", Count: 1},
			}},
			{Type: "no-policy-found", Domain: "other.example", Success: 7},
		},
	}}, meta)
	s.FlushReports(ctx)

	v, err := s.Reports(ctx, "ex.test", time.Now().Add(-30*24*time.Hour), "198.51.100.7")
	if err != nil {
		t.Fatal(err)
	}
	d := v.DMARC
	if d.Reports != 2 || d.Messages != 94 || d.Pass != 80 || d.Fail != 14 || d.Authenticated != 1 {
		t.Errorf("dmarc totals %+v", d)
	}
	if len(d.Sources) != 2 || d.Sources[0].IP != "192.0.2.10" || !d.Sources[0].Ours || d.Sources[1].Fail != 14 || d.Sources[1].Ours || d.Sources[1].Disposition != "reject" {
		t.Errorf("sources %+v", d.Sources)
	}
	if d.Sources[1].PTR != "host.evil.test" || d.Sources[0].PTR != "mail.ex.test" {
		t.Errorf("ptr %q %q", d.Sources[1].PTR, d.Sources[0].PTR)
	}
	if len(d.SourceRecords) != 4 || len(d.Reporters) != 1 || d.Reporters[0].Reports != 2 || d.Reporters[0].Authenticated != 1 {
		t.Errorf("records %d reporters %+v", len(d.SourceRecords), d.Reporters)
	}
	if len(d.Series) != 1 || d.Series[0].Pass != 80 {
		t.Errorf("series %+v", d.Series)
	}
	var unauth int
	for _, r := range d.List {
		if !r.Authenticated {
			unauth++
		}
	}
	if unauth != 1 {
		t.Errorf("unauthenticated reports %d", unauth)
	}
	tl := v.TLS
	if tl.Reports != 1 || tl.Success != 100 || tl.Failure != 3 || len(tl.FailureTypes) != 2 || tl.FailureTypes[0].Label != "certificate-expired" {
		t.Errorf("tls %+v", tl)
	}
	rd, err := s.Report(ctx, "ex.test", d.List[0].ID)
	if err != nil || len(rd.Records) != 3 {
		t.Errorf("report %+v %v", rd, err)
	}
	if _, err := s.Report(ctx, "second.test", d.List[0].ID); !errors.Is(err, ErrNoReport) {
		t.Errorf("report of another domain: %v", err)
	}
	td, err := s.Report(ctx, "ex.test", tl.List[0].ID)
	if err != nil || len(td.Policies) != 1 || len(td.Failures) != 2 {
		t.Errorf("tls report %+v %v", td, err)
	}
	for _, bad := range []string{"x", "dmarc-0", "dmarc-abc", "tls-999"} {
		if _, err := s.Report(ctx, "ex.test", bad); !errors.Is(err, ErrNoReport) {
			t.Errorf("%s: %v", bad, err)
		}
	}
}
