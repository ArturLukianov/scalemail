package posture

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"net/netip"
	"strconv"
	"strings"
	"testing"
)

func TestSPF(t *testing.T) {
	ctx := context.Background()
	out := netip.MustParseAddr("192.0.2.10")
	cases := []struct {
		name  string
		setup func(f *fakeDNS)
		check string
		st    Status
		code  string
	}{
		{"missing", func(f *fakeDNS) { f.txt("ex.test", "google-site-verification=x") }, "record", StatusFail, "spf.missing"},
		{"multiple", func(f *fakeDNS) { f.txt("ex.test", "v=spf1 -all", "v=spf1 mx -all") }, "record", StatusFail, "spf.multiple"},
		{"syntax", func(f *fakeDNS) { f.txt("ex.test", "v=spf1 ip4:300.1.1.1 -all") }, "syntax", StatusFail, "spf.syntax"},
		{"unknown mechanism", func(f *fakeDNS) { f.txt("ex.test", "v=spf1 foo:bar -all") }, "syntax", StatusFail, "spf.syntax"},
		{"hard fail", func(f *fakeDNS) { f.txt("ex.test", "v=spf1 ip4:192.0.2.10 -all") }, "all", StatusOK, "spf.all_fail"},
		{"soft fail", func(f *fakeDNS) { f.txt("ex.test", "v=spf1 ip4:192.0.2.10 ~all") }, "all", StatusWarn, "spf.all_softfail"},
		{"neutral", func(f *fakeDNS) { f.txt("ex.test", "v=spf1 ip4:192.0.2.10 ?all") }, "all", StatusFail, "spf.all_neutral"},
		{"pass all", func(f *fakeDNS) { f.txt("ex.test", "v=spf1 +all") }, "all", StatusFail, "spf.all_pass"},
		{"no all", func(f *fakeDNS) { f.txt("ex.test", "v=spf1 ip4:192.0.2.10") }, "all", StatusFail, "spf.all_missing"},
		{"all via redirect", func(f *fakeDNS) {
			f.txt("ex.test", "v=spf1 redirect=_spf.ex.test").txt("_spf.ex.test", "v=spf1 ip4:192.0.2.10 -all")
		}, "all", StatusOK, "spf.all_fail"},
		{"loop", func(f *fakeDNS) {
			f.txt("ex.test", "v=spf1 include:a.ex.test -all").txt("a.ex.test", "v=spf1 include:ex.test -all")
		}, "lookups", StatusFail, "spf.loop"},
		{"include without spf", func(f *fakeDNS) {
			f.txt("ex.test", "v=spf1 include:none.ex.test ip4:192.0.2.10 -all").txt("none.ex.test", "hello")
		}, "lookups", StatusFail, "spf.include_missing"},
		{"void lookups", func(f *fakeDNS) {
			f.txt("ex.test", "v=spf1 a:gone1.ex.test a:gone2.ex.test a:gone3.ex.test ip4:192.0.2.10 -all")
			f.nx["gone1.ex.test"], f.nx["gone2.ex.test"], f.nx["gone3.ex.test"] = true, true, true
		}, "void", StatusFail, "spf.void_exceeded"},
		{"one void lookup", func(f *fakeDNS) {
			f.txt("ex.test", "v=spf1 a:gone1.ex.test ip4:192.0.2.10 -all")
			f.nx["gone1.ex.test"] = true
		}, "void", StatusWarn, "spf.void"},
		{"ptr", func(f *fakeDNS) { f.txt("ex.test", "v=spf1 ptr ip4:192.0.2.10 -all") }, "ptr", StatusWarn, "spf.ptr"},
		{"outbound via mx", func(f *fakeDNS) {
			f.txt("ex.test", "v=spf1 mx -all").mx("ex.test", 10, "mail.ex.test").a("mail.ex.test", "192.0.2.10")
		}, "outbound", StatusOK, "spf.ip_pass"},
		{"outbound via include", func(f *fakeDNS) {
			f.txt("ex.test", "v=spf1 include:_s.ex.test -all").txt("_s.ex.test", "v=spf1 ip4:192.0.2.0/24 -all")
		}, "outbound", StatusOK, "spf.ip_pass"},
		{"outbound missing", func(f *fakeDNS) { f.txt("ex.test", "v=spf1 ip4:198.51.100.1 -all") }, "outbound", StatusFail, "spf.ip_not_authorized"},
		{"outbound behind macro", func(f *fakeDNS) { f.txt("ex.test", "v=spf1 exists:%{i}.spf.ex.test -all") }, "outbound", StatusUnknown, "spf.ip_unknown"},
		{"dns failure", func(f *fakeDNS) { f.fail["ex.test"] = true }, "record", StatusUnknown, "dns.error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			tc.setup(f)
			r := newTestRunner(f)
			r.outbound = []netip.Addr{out}
			cs := r.checkSPF(ctx, "ex.test")
			expect(t, find(t, cs, tc.check), tc.st, tc.code)
		})
	}
}

func TestSPFLookupCount(t *testing.T) {
	f := newFake()
	// 4 includes, each with 3 a: lookups: 4 + 12 = 16 > 10.
	var inc []string
	for _, n := range []string{"i1", "i2", "i3", "i4"} {
		inc = append(inc, "include:"+n+".ex.test")
		f.txt(n+".ex.test", "v=spf1 a:x."+n+".ex.test a:y."+n+".ex.test a:z."+n+".ex.test -all")
		for _, h := range []string{"x", "y", "z"} {
			f.a(h+"."+n+".ex.test", "192.0.2.1")
		}
	}
	f.txt("ex.test", "v=spf1 "+strings.Join(inc, " ")+" -all")
	cs := newTestRunner(f).checkSPF(context.Background(), "ex.test")
	c := find(t, cs, "lookups")
	expect(t, c, StatusFail, "spf.lookups_exceeded")
	if c.Params["count"] != "16" {
		t.Errorf("count %s", c.Params["count"])
	}
	// The include tree's records are shown.
	if len(find(t, cs, "record").Records) != 5 {
		t.Errorf("records %v", find(t, cs, "record").Records)
	}
}

func TestSPFBoundedOnDeepTree(t *testing.T) {
	f := newFake()
	// A chain of 100 includes: the walk stops at the depth and query caps.
	for i := range 100 {
		f.txt(name(i), "v=spf1 include:"+name(i+1)+" -all")
	}
	r := newTestRunner(f)
	r.outbound = []netip.Addr{netip.MustParseAddr("192.0.2.1")}
	cs := r.checkSPF(context.Background(), name(0))
	expect(t, find(t, cs, "lookups"), StatusFail, "spf.lookups_exceeded")
	if f.queries > spfMaxQueries+2 {
		t.Errorf("%d queries", f.queries)
	}
}

func name(i int) string { return "n" + strconv.Itoa(i) + ".ex.test" }

func TestSPFFixRecords(t *testing.T) {
	if got := spfStrict("v=spf1 mx ~all"); got != "v=spf1 mx -all" {
		t.Error(got)
	}
	if got := spfWithIPs("v=spf1 mx -all", []netip.Addr{netip.MustParseAddr("192.0.2.1"), netip.MustParseAddr("2001:db8::1")}); got != "v=spf1 mx ip4:192.0.2.1 ip6:2001:db8::1 -all" {
		t.Error(got)
	}
}

func dkimRecord(t *testing.T, pub any, extra string) string {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return "v=DKIM1; k=rsa; " + extra + "p=" + base64.StdEncoding.EncodeToString(der)
}

func TestDKIM(t *testing.T) {
	ctx := context.Background()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	short, _ := rsa.GenerateKey(rand.Reader, 1024)
	name := "lab._domainkey.ex.test"
	k := DKIMKey{Domain: "ex.test", Selector: "lab", Public: key.Public()}
	cases := []struct {
		name  string
		rec   []string
		key   DKIMKey
		check string
		st    Status
		code  string
	}{
		{"match", []string{dkimRecord(t, key.Public(), "")}, k, "match", StatusOK, "dkim.match"},
		{"mismatch", []string{dkimRecord(t, other.Public(), "")}, k, "match", StatusFail, "dkim.mismatch"},
		{"missing", nil, k, "record", StatusFail, "dkim.missing"},
		{"revoked", []string{"v=DKIM1; k=rsa; p="}, k, "key", StatusFail, "dkim.revoked"},
		{"testing", []string{dkimRecord(t, key.Public(), "t=y; ")}, k, "testing", StatusWarn, "dkim.testing"},
		{"short key", []string{dkimRecord(t, short.Public(), "")}, DKIMKey{Domain: "ex.test", Selector: "lab", Public: short.Public()}, "key", StatusWarn, "dkim.key_short"},
		{"garbage", []string{"v=DKIM1; k=rsa; p=!!!"}, k, "syntax", StatusFail, "dkim.syntax"},
		{"unparsable", []string{"v=DKIM1; k=rsa; p=AAAA"}, k, "key", StatusFail, "dkim.key_unparsable"},
		{"unreadable private key", []string{dkimRecord(t, key.Public(), "")}, DKIMKey{Domain: "ex.test", Selector: "lab", LoadErr: "x"}, "match", StatusUnknown, "dkim.key_unreadable"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			if tc.rec != nil {
				f.txt(name, tc.rec...)
			}
			r := newTestRunner(f)
			r.dkim = []DKIMKey{tc.key}
			cs := r.checkDKIM(ctx, "ex.test")
			c := find(t, cs, tc.check)
			expect(t, c, tc.st, tc.code)
			if c.Status == StatusFail && tc.key.Public != nil && (c.Fix == nil || c.Fix.Name != name || !strings.HasPrefix(c.Fix.Value, "v=DKIM1; k=rsa; p=")) {
				t.Errorf("no fix record: %+v", c.Fix)
			}
		})
	}
	// Ed25519 keys are compared too.
	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	f := newFake().txt(name, "v=DKIM1; k=ed25519; p="+base64.StdEncoding.EncodeToString(pub))
	r := newTestRunner(f)
	r.dkim = []DKIMKey{{Domain: "ex.test", Selector: "lab", Public: pub}}
	expect(t, find(t, r.checkDKIM(ctx, "ex.test"), "match"), StatusOK, "dkim.match")
	// No signing configured is information only.
	r.dkim = nil
	expect(t, find(t, r.checkDKIM(ctx, "ex.test"), "signing"), StatusInfo, "dkim.not_signing")
}

func TestDKIMNeverExposesPrivateKey(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := newFake().txt("lab._domainkey.ex.test", dkimRecord(t, other.Public(), ""))
	r := newTestRunner(f)
	r.dkim = []DKIMKey{{Domain: "ex.test", Selector: "lab", Public: key.Public()}}
	// A piece of the private exponent: whatever a check shows, not this.
	secret := base64.StdEncoding.EncodeToString(key.D.Bytes())[8:48]
	for _, c := range r.checkDKIM(context.Background(), "ex.test") {
		s := c.Code + c.Hint
		for _, v := range c.Params {
			s += v
		}
		if c.Fix != nil {
			s += c.Fix.Value
		}
		if strings.Contains(s, secret) {
			t.Fatal("private key material in a check")
		}
	}
}

func TestDMARC(t *testing.T) {
	ctx := context.Background()
	cases := []struct {
		name  string
		setup func(f *fakeDNS)
		check string
		st    Status
		code  string
	}{
		{"missing", func(f *fakeDNS) {}, "record", StatusFail, "dmarc.missing"},
		{"multiple", func(f *fakeDNS) { f.txt("_dmarc.ex.test", "v=DMARC1; p=reject", "v=DMARC1; p=none") }, "record", StatusFail, "dmarc.multiple"},
		{"bad policy", func(f *fakeDNS) { f.txt("_dmarc.ex.test", "v=DMARC1; p=block") }, "record", StatusFail, "dmarc.syntax"},
		{"none", func(f *fakeDNS) { f.txt("_dmarc.ex.test", "v=DMARC1; p=none; rua=mailto:d@ex.test") }, "policy", StatusWarn, "dmarc.policy_none"},
		{"reject", func(f *fakeDNS) { f.txt("_dmarc.ex.test", "v=DMARC1; p=reject; rua=mailto:d@ex.test") }, "policy", StatusOK, "dmarc.policy_reject"},
		{"quarantine", func(f *fakeDNS) { f.txt("_dmarc.ex.test", "v=DMARC1; p=quarantine; rua=mailto:d@ex.test") }, "policy", StatusOK, "dmarc.policy_quarantine"},
		{"sp none", func(f *fakeDNS) { f.txt("_dmarc.ex.test", "v=DMARC1; p=reject; sp=none; rua=mailto:d@ex.test") }, "subdomains", StatusWarn, "dmarc.sp_none"},
		{"pct", func(f *fakeDNS) { f.txt("_dmarc.ex.test", "v=DMARC1; p=reject; pct=50") }, "pct", StatusWarn, "dmarc.pct_partial"},
		{"no rua", func(f *fakeDNS) { f.txt("_dmarc.ex.test", "v=DMARC1; p=reject") }, "rua", StatusWarn, "dmarc.rua_missing"},
		{"external rua unauthorised", func(f *fakeDNS) {
			f.txt("_dmarc.ex.test", "v=DMARC1; p=reject; rua=mailto:dmarc@reports.example")
		}, "rua_auth", StatusWarn, "dmarc.rua_unauthorized"},
		{"external rua authorised", func(f *fakeDNS) {
			f.txt("_dmarc.ex.test", "v=DMARC1; p=reject; rua=mailto:dmarc@reports.example!10m")
			f.txt("ex.test._report._dmarc.reports.example", "v=DMARC1")
		}, "rua_auth", StatusOK, "dmarc.rua_authorized"},
		{"alignment shown", func(f *fakeDNS) { f.txt("_dmarc.ex.test", "v=DMARC1; p=reject; adkim=s; aspf=r") }, "alignment", StatusInfo, "dmarc.alignment"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFake()
			tc.setup(f)
			r := newTestRunner(f)
			r.reportAddrs = []string{"dmarc-reports@ex.test"}
			cs := r.checkDMARC(ctx, "ex.test")
			c := find(t, cs, tc.check)
			expect(t, c, tc.st, tc.code)
		})
	}
	f := newFake().txt("_dmarc.ex.test", "v=DMARC1; p=none; rua=mailto:d@ex.test")
	c := find(t, newTestRunner(f).checkDMARC(ctx, "ex.test"), "policy")
	if c.Fix == nil || c.Fix.Value != "v=DMARC1; p=quarantine; rua=mailto:d@ex.test" || c.Fix.Name != "_dmarc.ex.test" {
		t.Errorf("fix %+v", c.Fix)
	}
	if got := replaceTag("v=DMARC1; p=reject; rua=mailto:x@ex.test", "pct", "100"); got != "v=DMARC1; p=reject; pct=100; rua=mailto:x@ex.test" {
		t.Error(got)
	}
}

func TestMXAndPTR(t *testing.T) {
	ctx := context.Background()
	f := newFake().mx("ex.test", 10, "mail.ex.test").mx("ex.test", 20, "alias.ex.test").mx("ex.test", 30, "noaddr.ex.test")
	f.a("mail.ex.test", "192.0.2.10").cname("alias.ex.test", "mail.ex.test").a("alias.ex.test", "192.0.2.10")
	cs, hosts, null := newTestRunner(f).checkMX(ctx, "ex.test")
	if null || len(hosts) != 3 {
		t.Fatalf("hosts %v null %v", hosts, null)
	}
	expect(t, find(t, cs, "records"), StatusOK, "mx.present")
	expect(t, find(t, cs, "host", "mail.ex.test"), StatusOK, "mx.host_ok")
	expect(t, find(t, cs, "host", "alias.ex.test"), StatusFail, "mx.cname")
	expect(t, find(t, cs, "host", "noaddr.ex.test"), StatusFail, "mx.no_address")

	f = newFake().mx("null.test", 0, "")
	cs, _, null = newTestRunner(f).checkMX(ctx, "null.test")
	if !null {
		t.Error("null MX not recognised")
	}
	expect(t, find(t, cs, "records"), StatusInfo, "mx.null")
	f = newFake()
	f.nx["gone.test"] = true
	cs, _, _ = newTestRunner(f).checkMX(ctx, "gone.test")
	expect(t, find(t, cs, "records"), StatusFail, "mx.nxdomain")
	cs, _, _ = newTestRunner(newFake()).checkMX(ctx, "nomx.test")
	expect(t, find(t, cs, "records"), StatusWarn, "mx.missing")

	f = newFake().ptr("192.0.2.10", "mail.ex.test").a("mail.ex.test", "192.0.2.10").ptr("192.0.2.11", "other.ex.test").a("other.ex.test", "192.0.2.99")
	r := newTestRunner(f)
	r.outbound = []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.12")}
	cs = r.checkPTR(ctx)
	expect(t, find(t, cs, "ptr", "192.0.2.10"), StatusOK, "ptr.ok")
	expect(t, find(t, cs, "ptr", "192.0.2.11"), StatusFail, "ptr.not_confirmed")
	expect(t, find(t, cs, "ptr", "192.0.2.12"), StatusFail, "ptr.missing")
}

func TestDNSBL(t *testing.T) {
	f := newFake().a("10.2.0.192.bl.example", "127.0.0.2").a("11.2.0.192.bl.example", "127.255.255.254")
	f.txt("10.2.0.192.bl.example", "listed for spam")
	r := newTestRunner(f)
	r.outbound = []netip.Addr{netip.MustParseAddr("192.0.2.10"), netip.MustParseAddr("192.0.2.11"), netip.MustParseAddr("192.0.2.12")}
	r.dnsbl = []string{"bl.example"}
	cs := r.checkDNSBL(context.Background())
	expect(t, find(t, cs, "listing", "192.0.2.10 bl.example"), StatusFail, "dnsbl.listed")
	expect(t, find(t, cs, "listing", "192.0.2.11 bl.example"), StatusUnknown, "dnsbl.refused")
	expect(t, find(t, cs, "listing", "192.0.2.12 bl.example"), StatusOK, "dnsbl.clean")
	// Off without zones: no query at all.
	r.dnsbl = nil
	f.queries = 0
	_ = r.shared(context.Background())
	if f.queries != 3 { // the three PTR lookups only
		t.Errorf("%d queries with DNSBL off", f.queries)
	}
}

func TestTLSRPTAndMTASTSRecords(t *testing.T) {
	ctx := context.Background()
	r := newTestRunner(newFake().txt("_smtp._tls.ex.test", "v=TLSRPTv1; rua=mailto:tlsrpt@ex.test"))
	expect(t, find(t, r.checkTLSRPT(ctx, "ex.test"), "record"), StatusOK, "tls_rpt.present")
	r = newTestRunner(newFake().txt("_smtp._tls.ex.test", "v=TLSRPTv1; rua=ftp://x"))
	expect(t, find(t, r.checkTLSRPT(ctx, "ex.test"), "record"), StatusFail, "tls_rpt.no_rua")
	r = newTestRunner(newFake())
	r.reportAddrs = []string{"dmarc@ex.test", "tlsrpt@ex.test"}
	c := find(t, r.checkTLSRPT(ctx, "ex.test"), "record")
	expect(t, c, StatusWarn, "tls_rpt.missing")
	if c.Fix == nil || c.Fix.Value != "v=TLSRPTv1; rua=mailto:tlsrpt@ex.test" {
		t.Errorf("fix %+v", c.Fix)
	}
	r = newTestRunner(newFake())
	expect(t, find(t, r.checkMTASTS(ctx, "ex.test", nil), "record"), StatusWarn, "mta_sts.missing")
	r = newTestRunner(newFake().txt("_mta-sts.ex.test", "v=STSv1; id=bad-id!"))
	expect(t, find(t, r.checkMTASTS(ctx, "ex.test", nil), "record"), StatusFail, "mta_sts.bad_record")
}

func TestSTSPolicy(t *testing.T) {
	pol, err := parseSTSPolicy("version: STSv1\r\nmode: enforce\r\nmx: mail.ex.test\r\nmx: *.backup.ex.test\r\nmax_age: 604800\r\n")
	if err != nil || pol.Mode != "enforce" || len(pol.MX) != 2 || pol.MaxAge != 604800 {
		t.Fatalf("%+v %v", pol, err)
	}
	for _, bad := range []string{
		"version: STSv2\nmode: enforce\nmx: a\nmax_age: 1",
		"version: STSv1\nmode: always\nmx: a\nmax_age: 1",
		"version: STSv1\nmode: enforce\nmax_age: 1",
		"version: STSv1\nmode: enforce\nmx: a",
		"garbage",
	} {
		if _, err := parseSTSPolicy(bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	for _, tc := range []struct {
		pat, host string
		ok        bool
	}{
		{"mail.ex.test", "mail.ex.test", true},
		{"mail.ex.test", "MAIL.ex.test", true},
		{"*.ex.test", "mail.ex.test", true},
		{"*.ex.test", "a.mail.ex.test", false},
		{"*.ex.test", "ex.test", false},
		{"mail.ex.test", "mail2.ex.test", false},
	} {
		if stsMatch(tc.pat, tc.host) != tc.ok {
			t.Errorf("%s ~ %s", tc.pat, tc.host)
		}
	}
}

func TestStatusOrder(t *testing.T) {
	cs := []Check{{Status: StatusOK}, {Status: StatusInfo}, {Status: StatusWarn}}
	if Overall(cs) != StatusWarn {
		t.Error(Overall(cs))
	}
	if Overall(append(cs, Check{Status: StatusFail})) != StatusFail {
		t.Error("fail not worst")
	}
	if Overall([]Check{{Status: StatusInfo}, {Status: StatusUnknown}}) != StatusUnknown {
		t.Error("unknown")
	}
	if StatusInfo.Bad() || StatusUnknown.Bad() || !StatusWarn.Bad() {
		t.Error("Bad")
	}
}
