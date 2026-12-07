package posture

import (
	"bufio"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pool *x509.CertPool
}

func newCA(t *testing.T) *testCA {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(365 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	pool := x509.NewCertPool()
	pool.AddCert(c)
	return &testCA{cert: c, key: key, pool: pool}
}

// leaf issues a server certificate for names valid until notAfter; a nil
// CA makes it self-signed.
func (ca *testCA) leaf(t *testing.T, notAfter time.Time, names ...string) tls.Certificate {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: names[0]},
		NotBefore: time.Now().Add(-48 * time.Hour), NotAfter: notAfter, DNSNames: names,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature,
	}
	parent, signer := tmpl, any(key)
	if ca != nil {
		parent, signer = ca.cert, ca.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, signer)
	if err != nil {
		t.Fatal(err)
	}
	leaf, _ := x509.ParseCertificate(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}
}

type smtpServer struct {
	starttls bool
	maxVer   uint16
	cert     tls.Certificate
	gotMail  bool
	gotQuit  chan bool
}

// serveSMTP runs a minimal SMTP server on 127.0.0.1 and returns its port.
func serveSMTP(t *testing.T, s *smtpServer) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	s.gotQuit = make(chan bool, 1)
	go func() {
		c, err := ln.Accept()
		if err != nil {
			return
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(5 * time.Second))
		br := bufio.NewReader(c)
		c.Write([]byte("220 mx.test ESMTP\r\n"))
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return
			}
			cmd := strings.ToUpper(strings.TrimSpace(line))
			switch {
			case strings.HasPrefix(cmd, "EHLO"):
				if s.starttls {
					c.Write([]byte("250-mx.test\r\n250-PIPELINING\r\n250 STARTTLS\r\n"))
				} else {
					c.Write([]byte("250-mx.test\r\n250 PIPELINING\r\n"))
				}
			case cmd == "STARTTLS":
				c.Write([]byte("220 go ahead\r\n"))
				cfg := &tls.Config{Certificates: []tls.Certificate{s.cert}, MinVersion: tls.VersionTLS10}
				if s.maxVer != 0 {
					cfg.MaxVersion = s.maxVer
				}
				tc := tls.Server(c, cfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				l, _ := bufio.NewReader(tc).ReadString('\n')
				s.gotQuit <- strings.TrimSpace(l) == "QUIT"
				return
			case strings.HasPrefix(cmd, "MAIL"):
				s.gotMail = true
			case cmd == "QUIT":
				c.Write([]byte("221 bye\r\n"))
				s.gotQuit <- true
				return
			}
		}
	}()
	return ln.Addr().(*net.TCPAddr).Port
}

func tlsRunner(t *testing.T, ca *testCA, f *fakeDNS) *runner {
	g, _ := NewGuard([]string{"127.0.0.0/8"})
	return &runner{res: f, guard: g, roots: ca.pool, ehlo: "posture.test"}
}

func TestTLSProbe(t *testing.T) {
	ca := newCA(t)
	day := 24 * time.Hour
	cases := []struct {
		name   string
		srv    smtpServer
		checks map[string][2]string
	}{
		{"good", smtpServer{starttls: true, cert: ca.leaf(t, time.Now().Add(90*day), "mx.ex.test")}, map[string][2]string{
			"starttls": {"ok", "tls.starttls_ok"}, "version": {"ok", "tls.version_ok"}, "chain": {"ok", "tls.chain_ok"},
			"name": {"ok", "tls.name_ok"}, "expiry": {"ok", "tls.expiry_ok"},
		}},
		{"expires in 10 days", smtpServer{starttls: true, cert: ca.leaf(t, time.Now().Add(10*day+time.Hour), "mx.ex.test")}, map[string][2]string{
			"expiry": {"warn", "tls.expires_soon"},
		}},
		{"expires in 3 days", smtpServer{starttls: true, cert: ca.leaf(t, time.Now().Add(3*day), "mx.ex.test")}, map[string][2]string{
			"expiry": {"fail", "tls.expires_soon"},
		}},
		{"expired", smtpServer{starttls: true, cert: ca.leaf(t, time.Now().Add(-day), "mx.ex.test")}, map[string][2]string{
			"expiry": {"fail", "tls.expired"}, "chain": {"fail", "tls.chain_invalid"},
		}},
		{"wrong name", smtpServer{starttls: true, cert: ca.leaf(t, time.Now().Add(90*day), "other.ex.test")}, map[string][2]string{
			"name": {"fail", "tls.name_mismatch"}, "chain": {"ok", "tls.chain_ok"},
		}},
		{"self-signed", smtpServer{starttls: true, cert: (*testCA)(nil).leaf(t, time.Now().Add(90*day), "mx.ex.test")}, map[string][2]string{
			"chain": {"fail", "tls.chain_invalid"},
		}},
		{"no starttls", smtpServer{starttls: false}, map[string][2]string{
			"starttls": {"fail", "tls.starttls_missing"},
		}},
		{"tls 1.0", smtpServer{starttls: true, maxVer: tls.VersionTLS10, cert: ca.leaf(t, time.Now().Add(90*day), "mx.ex.test")}, map[string][2]string{
			"version": {"fail", "tls.version_old"},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			srv := tc.srv
			port := serveSMTP(t, &srv)
			r := tlsRunner(t, ca, newFake().a("mx.ex.test", "127.0.0.1"))
			pr := r.probeTLS(context.Background(), "mx.ex.test", port, "smtp")
			cs := r.tlsChecks(pr)
			for name, want := range tc.checks {
				c := find(t, cs, name)
				expect(t, c, Status(want[0]), want[1])
			}
			select {
			case q := <-srv.gotQuit:
				if !q {
					t.Error("no QUIT after the handshake")
				}
			case <-time.After(3 * time.Second):
				t.Error("server saw no QUIT")
			}
			if srv.gotMail {
				t.Error("the probe sent MAIL FROM")
			}
		})
	}
}

func TestTLSCertDetails(t *testing.T) {
	ca := newCA(t)
	srv := smtpServer{starttls: true, cert: ca.leaf(t, time.Now().Add(40*24*time.Hour), "mx.ex.test", "mail.ex.test")}
	port := serveSMTP(t, &srv)
	r := tlsRunner(t, ca, newFake().a("mx.ex.test", "127.0.0.1"))
	cs := r.tlsChecks(r.probeTLS(context.Background(), "mx.ex.test", port, "smtp"))
	ci := find(t, cs, "expiry").Cert
	if ci == nil || ci.DaysLeft < 38 || ci.DaysLeft > 40 || len(ci.SANs) != 2 || !strings.Contains(ci.Issuer, "Test CA") || ci.KeyType != "ECDSA" || ci.TLSVersion == "" {
		t.Errorf("%+v", ci)
	}
}

func TestTLSGuard(t *testing.T) {
	ca := newCA(t)
	srv := smtpServer{starttls: true, cert: ca.leaf(t, time.Now().Add(90*24*time.Hour), "mx.ex.test")}
	port := serveSMTP(t, &srv)
	r := tlsRunner(t, ca, newFake().a("mx.ex.test", "127.0.0.1").a("meta.ex.test", "169.254.169.254"))
	r.guard, _ = NewGuard(nil)
	c := find(t, r.tlsChecks(r.probeTLS(context.Background(), "mx.ex.test", port, "smtp")), "connect")
	expect(t, c, StatusUnknown, "tls.blocked_address")
	// Link-local stays refused even when a wide range is allowed.
	r.guard, _ = NewGuard([]string{"0.0.0.0/0"})
	c = find(t, r.tlsChecks(r.probeTLS(context.Background(), "meta.ex.test", 25, "smtp")), "connect")
	expect(t, c, StatusUnknown, "tls.blocked_address")
	for _, s := range []string{"10.0.0.1", "127.0.0.1", "192.168.1.1", "100.64.0.1", "::1", "fe80::1", "fc00::1"} {
		g, _ := NewGuard(nil)
		if g.Check(netip.MustParseAddr(s)) == nil {
			t.Errorf("%s allowed", s)
		}
	}
	g, _ := NewGuard([]string{"10.77.0.0/24"})
	if g.Check(netip.MustParseAddr("10.77.0.10")) != nil || g.Check(netip.MustParseAddr("10.78.0.10")) == nil {
		t.Error("allow_private_cidrs")
	}
}

func TestIMAPAndImplicitTLS(t *testing.T) {
	ca := newCA(t)
	cert := ca.leaf(t, time.Now().Add(90*24*time.Hour), "imap.ex.test")
	ln, _ := net.Listen("tcp", "127.0.0.1:0")
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer c.Close()
				c.Write([]byte("* OK IMAP ready\r\n"))
				br := bufio.NewReader(c)
				l, _ := br.ReadString('\n')
				if strings.HasPrefix(l, "a1 STARTTLS") {
					c.Write([]byte("a1 OK Begin TLS\r\n"))
					tls.Server(c, &tls.Config{Certificates: []tls.Certificate{cert}}).Handshake()
				}
			}()
		}
	}()
	r := tlsRunner(t, ca, newFake().a("imap.ex.test", "127.0.0.1"))
	port := ln.Addr().(*net.TCPAddr).Port
	cs := r.tlsChecks(r.probeTLS(context.Background(), "imap.ex.test", port, "imap"))
	expect(t, find(t, cs, "starttls"), StatusOK, "tls.starttls_ok")
	expect(t, find(t, cs, "chain"), StatusOK, "tls.chain_ok")

	tln, _ := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{Certificates: []tls.Certificate{cert}})
	defer tln.Close()
	go func() {
		c, err := tln.Accept()
		if err == nil {
			c.(*tls.Conn).Handshake()
			c.Close()
		}
	}()
	cs = r.tlsChecks(r.probeTLS(context.Background(), "imap.ex.test", tln.Addr().(*net.TCPAddr).Port, "none"))
	expect(t, find(t, cs, "name"), StatusOK, "tls.name_ok")
}

func TestDANE(t *testing.T) {
	ca := newCA(t)
	cert := ca.leaf(t, time.Now().Add(90*24*time.Hour), "mx.ex.test")
	spki := sha256.Sum256(cert.Leaf.RawSubjectPublicKeyInfo)
	chain := []*x509.Certificate{cert.Leaf}
	if !tlsaMatches(&TLSA{Usage: 3, Selector: 1, Matching: 1, Data: spki[:]}, chain, false) {
		t.Error("3 1 1 should match")
	}
	full := sha256.Sum256(cert.Leaf.Raw)
	if !tlsaMatches(&TLSA{Usage: 3, Selector: 0, Matching: 1, Data: full[:]}, chain, false) {
		t.Error("3 0 1 should match")
	}
	if tlsaMatches(&TLSA{Usage: 1, Selector: 1, Matching: 1, Data: spki[:]}, chain, false) {
		t.Error("PKIX-EE needs a valid chain")
	}
	if tlsaMatches(&TLSA{Usage: 3, Selector: 1, Matching: 1, Data: make([]byte, 32)}, chain, true) {
		t.Error("wrong digest matched")
	}

	r := tlsRunner(t, ca, newFake().tlsa("_25._tcp.mx.ex.test", &TLSA{Usage: 3, Selector: 1, Matching: 1, Data: spki[:]}).tlsa("_25._tcp.bad.ex.test", &TLSA{Usage: 3, Selector: 1, Matching: 1, Data: make([]byte, 32)}))
	hosts := []mxHost{{Host: "mx.ex.test"}, {Host: "bad.ex.test"}, {Host: "none.ex.test"}}
	probes := map[string]probe{"mx.ex.test": {chain: chain}, "bad.ex.test": {chain: chain}, "none.ex.test": {chain: chain}}
	cs := r.checkDNSSEC(context.Background(), "ex.test", hosts, probes)
	expect(t, find(t, cs, "dnssec"), StatusInfo, "dnssec.not_validated")
	expect(t, find(t, cs, "tlsa", "mx.ex.test"), StatusOK, "dane.match")
	c := find(t, cs, "tlsa", "bad.ex.test")
	expect(t, c, StatusFail, "dane.mismatch")
	if c.Fix == nil || c.Fix.Type != "TLSA" || !strings.HasPrefix(c.Fix.Value, "3 1 1 ") {
		t.Errorf("fix %+v", c.Fix)
	}
	expect(t, find(t, cs, "tlsa", "none.ex.test"), StatusInfo, "dane.none")
	r.res.(*fakeDNS).ad = true
	expect(t, find(t, r.checkDNSSEC(context.Background(), "ex.test", nil, nil), "dnssec"), StatusInfo, "dnssec.validated")
}

// stsServer serves an MTA-STS policy over TLS on a free port.
func stsServer(t *testing.T, cert tls.Certificate, h http.HandlerFunc) int {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.Listener.Addr().(*net.TCPAddr).Port
}

func TestMTASTS(t *testing.T) {
	ca := newCA(t)
	cert := ca.leaf(t, time.Now().Add(90*24*time.Hour), "mta-sts.ex.test")
	policy := "version: STSv1\nmode: enforce\nmx: mail.ex.test\nmax_age: 604800\n"
	run := func(h http.HandlerFunc, c tls.Certificate) []Check {
		port := stsServer(t, c, h)
		f := newFake().txt("_mta-sts.ex.test", "v=STSv1; id=20261207").a("mta-sts.ex.test", "127.0.0.1")
		r := tlsRunner(t, ca, f)
		r.stsPort = port
		return r.checkMTASTS(context.Background(), "ex.test", []mxHost{{Host: "mail.ex.test"}, {Host: "backup.other.test"}})
	}
	serve := func(body, ctype string) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/.well-known/mta-sts.txt" {
				http.NotFound(w, r)
				return
			}
			w.Header().Set("Content-Type", ctype)
			w.Write([]byte(body))
		}
	}
	cs := run(serve(policy, "text/plain"), cert)
	expect(t, find(t, cs, "record"), StatusOK, "mta_sts.present")
	expect(t, find(t, cs, "policy"), StatusOK, "mta_sts.policy_ok")
	expect(t, find(t, cs, "mode"), StatusOK, "mta_sts.mode_enforce")
	expect(t, find(t, cs, "mx", "mail.ex.test"), StatusOK, "mta_sts.mx_match")
	expect(t, find(t, cs, "mx", "backup.other.test"), StatusFail, "mta_sts.mx_mismatch")

	cs = run(serve(strings.Replace(policy, "enforce", "testing", 1), "text/plain; charset=utf-8"), cert)
	expect(t, find(t, cs, "mode"), StatusWarn, "mta_sts.mode_testing")

	cs = run(serve(policy, "text/html"), cert)
	expect(t, find(t, cs, "content_type"), StatusWarn, "mta_sts.content_type")

	// A redirect is not followed.
	cs = run(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "https://elsewhere.example/policy", http.StatusFound)
	}, cert)
	expect(t, find(t, cs, "policy"), StatusFail, "mta_sts.fetch_failed")

	// More than 64 KiB is refused.
	cs = run(serve(policy+strings.Repeat("# padding\n", 7000), "text/plain"), cert)
	c := find(t, cs, "policy")
	expect(t, c, StatusFail, "mta_sts.fetch_failed")
	if !strings.Contains(c.Params["error"], "larger") {
		t.Error(c.Params)
	}

	// An invalid certificate fails the fetch.
	cs = run(serve(policy, "text/plain"), (*testCA)(nil).leaf(t, time.Now().Add(90*24*time.Hour), "mta-sts.ex.test"))
	expect(t, find(t, cs, "policy"), StatusFail, "mta_sts.fetch_failed")

	cs = run(serve("version: STSv1\nmode: sometimes\n", "text/plain"), cert)
	expect(t, find(t, cs, "policy"), StatusFail, "mta_sts.policy_invalid")
}
