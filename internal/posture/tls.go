package posture

import (
	"bufio"
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// TLS: connect to each MX on port 25 and to each configured endpoint, say
// EHLO (or the IMAP equivalent), ask for STARTTLS, complete the handshake
// and look at what was presented. The SMTP probe sends QUIT after the
// handshake and never MAIL FROM, so no mail transaction starts.

// Certificate expiry thresholds in days.
const (
	certWarnDays = 21
	certFailDays = 7
)

const (
	probeTimeout   = 15 * time.Second
	dialTimeout    = 8 * time.Second
	maxLineBytes   = 1024
	maxReplyLines  = 64
	maxProbeAddrs  = 2
	maxTLSAPerHost = 8
)

var (
	ErrBlockedAddress = errors.New("address not allowed")
	errNoAddress      = errors.New("host has no address")
)

// blockedPrefixes are refused besides what netip classifies as loopback,
// private, link-local, multicast or unspecified (same list as pagecheck).
var blockedPrefixes = mustPrefixes(
	"0.0.0.0/8", "100.64.0.0/10", "192.0.0.0/24", "192.0.2.0/24", "198.18.0.0/15",
	"198.51.100.0/24", "203.0.113.0/24", "240.0.0.0/4", "::/96", "64:ff9b::/96",
	"64:ff9b:1::/48", "100::/64", "2001::/32", "2001:db8::/32", "2002::/16", "fec0::/10",
	"fd00:ec2::254/128",
)

// neverAllowed cannot be opened by allow_private_cidrs (metadata services).
var neverAllowed = mustPrefixes("169.254.0.0/16", "fe80::/10", "fd00:ec2::254/128")

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// Guard decides which addresses the checks may connect to.
type Guard struct {
	allow []netip.Prefix
}

// NewGuard opens the given private ranges (the lab network).
func NewGuard(allow []string) (*Guard, error) {
	g := &Guard{}
	for _, s := range allow {
		pf, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		g.allow = append(g.allow, pf.Masked())
	}
	return g, nil
}

func inAny(ip netip.Addr, ps []netip.Prefix) bool {
	for _, pf := range ps {
		if pf.Contains(ip) {
			return true
		}
	}
	return false
}

// Check returns nil for an address that may be connected to.
func (g *Guard) Check(ip netip.Addr) error {
	ip = ip.Unmap().WithZone("")
	if !ip.IsValid() {
		return ErrBlockedAddress
	}
	if inAny(ip, neverAllowed) {
		return fmt.Errorf("%w: %s is link-local or a metadata address", ErrBlockedAddress, ip)
	}
	if inAny(ip, g.allow) {
		return nil
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() ||
		!ip.IsGlobalUnicast() || inAny(ip, blockedPrefixes) {
		return fmt.Errorf("%w: %s is not a public address", ErrBlockedAddress, ip)
	}
	return nil
}

func (g *Guard) control(_, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrBlockedAddress, address)
	}
	return g.Check(ap.Addr())
}

// dial connects to host:port through the guard: the name is resolved with
// the configured resolver, every address checked, and the checked address
// dialled (not the name), so a second DNS answer cannot redirect it.
func (r *runner) dial(ctx context.Context, host string, port int) (net.Conn, error) {
	var addrs []netip.Addr
	if a, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{a}
	} else {
		as, err := r.lookupAddrs(ctx, host)
		if err != nil {
			return nil, err
		}
		addrs = as
	}
	if len(addrs) == 0 {
		return nil, errNoAddress
	}
	var allowed []netip.Addr
	var blockErr error
	for _, a := range addrs {
		if err := r.guard.Check(a); err != nil {
			blockErr = err
			continue
		}
		allowed = append(allowed, a)
	}
	if len(allowed) == 0 {
		return nil, blockErr
	}
	d := net.Dialer{Timeout: dialTimeout, Control: r.guard.control}
	var lastErr error
	for i, a := range allowed {
		if i == maxProbeAddrs {
			break
		}
		c, err := d.DialContext(ctx, "tcp", netip.AddrPortFrom(a, uint16(port)).String())
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// probe is what one TLS connection showed.
type probe struct {
	host     string
	port     int
	mode     string
	offered  bool // STARTTLS offered (always true for mode none)
	chain    []*x509.Certificate
	version  uint16
	cipher   uint16
	stageErr string // connect, starttls or handshake
	err      error
}

// lineReader reads protocol lines with bounded length and count.
type lineReader struct {
	br *bufio.Reader
}

func (l *lineReader) line() (string, error) {
	var buf []byte
	for {
		frag, isPrefix, err := l.br.ReadLine()
		if err != nil {
			return "", err
		}
		buf = append(buf, frag...)
		if len(buf) > maxLineBytes {
			return "", errors.New("line too long")
		}
		if !isPrefix {
			return string(buf), nil
		}
	}
}

// smtpReply reads a (multi-line) SMTP reply and returns its code and lines.
func (l *lineReader) smtpReply() (int, []string, error) {
	var lines []string
	for range maxReplyLines {
		s, err := l.line()
		if err != nil {
			return 0, lines, err
		}
		if len(s) < 3 {
			return 0, lines, fmt.Errorf("malformed reply %q", clip(s, 64))
		}
		code, err := strconv.Atoi(s[:3])
		if err != nil {
			return 0, lines, fmt.Errorf("malformed reply %q", clip(s, 64))
		}
		lines = append(lines, s)
		if len(s) == 3 || s[3] == ' ' {
			return code, lines, nil
		}
	}
	return 0, lines, errors.New("reply too long")
}

func (r *runner) probeTLS(ctx context.Context, host string, port int, mode string) probe {
	pr := probe{host: host, port: port, mode: mode}
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()
	conn, err := r.dial(ctx, host, port)
	if err != nil {
		pr.stageErr, pr.err = "connect", err
		return pr
	}
	defer conn.Close()
	dl, _ := ctx.Deadline()
	_ = conn.SetDeadline(dl)
	lr := &lineReader{br: bufio.NewReaderSize(conn, 4096)}
	switch mode {
	case "smtp":
		code, _, err := lr.smtpReply()
		if err != nil || code != 220 {
			pr.stageErr, pr.err = "connect", fmt.Errorf("greeting: code %d %v", code, err)
			return pr
		}
		fmt.Fprintf(conn, "EHLO %s\r\n", r.ehlo)
		code, lines, err := lr.smtpReply()
		if err != nil || code != 250 {
			pr.stageErr, pr.err = "connect", fmt.Errorf("EHLO: code %d %v", code, err)
			return pr
		}
		for _, l := range lines[1:] {
			if len(l) > 4 && strings.EqualFold(strings.Fields(l[4:] + " x")[0], "STARTTLS") {
				pr.offered = true
			}
		}
		if !pr.offered {
			fmt.Fprintf(conn, "QUIT\r\n")
			return pr
		}
		fmt.Fprintf(conn, "STARTTLS\r\n")
		if code, _, err := lr.smtpReply(); err != nil || code != 220 {
			pr.stageErr, pr.err = "starttls", fmt.Errorf("STARTTLS: code %d %v", code, err)
			return pr
		}
	case "imap":
		g, err := lr.line()
		if err != nil || !strings.HasPrefix(g, "* OK") {
			pr.stageErr, pr.err = "connect", fmt.Errorf("greeting: %v", err)
			return pr
		}
		fmt.Fprintf(conn, "a1 STARTTLS\r\n")
		for range maxReplyLines {
			l, err := lr.line()
			if err != nil {
				pr.stageErr, pr.err = "starttls", err
				return pr
			}
			if strings.HasPrefix(l, "a1 ") {
				pr.offered = strings.HasPrefix(strings.ToUpper(l), "A1 OK")
				break
			}
		}
		if !pr.offered {
			fmt.Fprintf(conn, "a2 LOGOUT\r\n")
			return pr
		}
	default:
		pr.offered = true
	}
	if lr.br.Buffered() > 0 {
		// Data after the STARTTLS reply would be read as plaintext
		// injected before the handshake (CVE-2011-0411 class): refuse.
		pr.stageErr, pr.err = "starttls", errors.New("server sent data before the TLS handshake")
		return pr
	}
	tc := tls.Client(conn, &tls.Config{
		ServerName: hostForSNI(host),
		// Verification is done below by hand so that a bad certificate is
		// described instead of only refused.
		InsecureSkipVerify: true, //nolint:gosec
		MinVersion:         tls.VersionTLS10,
	})
	if err := tc.HandshakeContext(ctx); err != nil {
		pr.stageErr, pr.err = "handshake", err
		return pr
	}
	st := tc.ConnectionState()
	pr.chain, pr.version, pr.cipher = st.PeerCertificates, st.Version, st.CipherSuite
	switch mode {
	case "smtp":
		fmt.Fprintf(tc, "QUIT\r\n")
	case "imap":
		fmt.Fprintf(tc, "a2 LOGOUT\r\n")
	}
	_ = tc.Close()
	return pr
}

func hostForSNI(h string) string {
	if _, err := netip.ParseAddr(h); err == nil {
		return ""
	}
	return h
}

// describeCert verifies the chain against the configured roots and the
// name against host.
func (r *runner) describeCert(chain []*x509.Certificate, host string, version, cipher uint16) *CertInfo {
	if len(chain) == 0 {
		return nil
	}
	leaf := chain[0]
	sum := sha256.Sum256(leaf.Raw)
	ci := &CertInfo{
		Subject: clip(leaf.Subject.String(), 256), Issuer: clip(leaf.Issuer.String(), 256),
		NotBefore: leaf.NotBefore.UTC(), NotAfter: leaf.NotAfter.UTC(),
		DaysLeft: int(time.Until(leaf.NotAfter).Hours() / 24), SigAlg: leaf.SignatureAlgorithm.String(),
		SHA256: hex.EncodeToString(sum[:]),
	}
	if time.Now().After(leaf.NotAfter) {
		ci.DaysLeft = -int(time.Since(leaf.NotAfter).Hours()/24) - 1
	}
	for i, n := range leaf.DNSNames {
		if i == 20 {
			break
		}
		ci.SANs = append(ci.SANs, clip(n, 253))
	}
	for _, ip := range leaf.IPAddresses {
		ci.SANs = append(ci.SANs, ip.String())
	}
	switch k := leaf.PublicKey.(type) {
	case *rsa.PublicKey:
		ci.KeyType, ci.KeyBits = "RSA", k.N.BitLen()
	case *ecdsa.PublicKey:
		ci.KeyType, ci.KeyBits = "ECDSA", k.Curve.Params().BitSize
	case ed25519.PublicKey:
		ci.KeyType, ci.KeyBits = "Ed25519", 256
	default:
		ci.KeyType = "other"
	}
	if version != 0 {
		ci.TLSVersion = tls.VersionName(version)
		ci.Cipher = tls.CipherSuiteName(cipher)
	}
	inter := x509.NewCertPool()
	for i, c := range chain[1:] {
		if i == 8 {
			break
		}
		inter.AddCert(c)
	}
	opts := x509.VerifyOptions{Roots: r.roots, Intermediates: inter, CurrentTime: time.Now()}
	if _, err := leaf.Verify(opts); err != nil {
		ci.ChainError = clip(err.Error(), 300)
	} else {
		ci.ChainValid = true
	}
	ci.NameMatch = leaf.VerifyHostname(host) == nil
	return ci
}

// tlsChecks turns a probe into checks for target "host:port".
func (r *runner) tlsChecks(pr probe) []Check {
	target := net.JoinHostPort(pr.host, strconv.Itoa(pr.port))
	ck := func(n string, st Status, code string, params map[string]string) Check {
		return Check{Family: FamilyTLS, Name: n, Target: target, Status: st, Code: code, Params: params}
	}
	if pr.stageErr == "connect" {
		if errors.Is(pr.err, ErrBlockedAddress) {
			c := ck("connect", StatusUnknown, "tls.blocked_address", p("error", pr.err.Error()))
			c.Hint = "tls.allow_private"
			return []Check{c}
		}
		return []Check{ck("connect", StatusFail, "tls.connect_failed", p("error", pr.err.Error()))}
	}
	var out []Check
	if pr.mode != "none" {
		if !pr.offered {
			c := ck("starttls", StatusFail, "tls.starttls_missing", p("mode", pr.mode))
			c.Hint = "tls.enable_starttls"
			return []Check{c}
		}
		if pr.stageErr == "starttls" {
			return []Check{ck("starttls", StatusFail, "tls.starttls_failed", p("error", pr.err.Error()))}
		}
		out = append(out, ck("starttls", StatusOK, "tls.starttls_ok", p("mode", pr.mode)))
	}
	if pr.stageErr == "handshake" {
		c := ck("handshake", StatusFail, "tls.handshake_failed", p("error", pr.err.Error()))
		c.Hint = "tls.fix_server"
		return append(out, c)
	}
	ci := r.describeCert(pr.chain, pr.host, pr.version, pr.cipher)
	if ci == nil {
		return append(out, ck("handshake", StatusFail, "tls.no_certificate", nil))
	}
	add := func(c Check) {
		c.Cert = ci
		out = append(out, c)
	}
	ver := ck("version", StatusOK, "tls.version_ok", p("version", ci.TLSVersion, "cipher", ci.Cipher))
	if pr.version < tls.VersionTLS12 {
		ver.Status, ver.Code, ver.Hint = StatusFail, "tls.version_old", "tls.min_tls12"
	}
	add(ver)
	ch := ck("chain", StatusOK, "tls.chain_ok", p("issuer", ci.Issuer))
	if !ci.ChainValid {
		ch.Status, ch.Code, ch.Params["error"], ch.Hint = StatusFail, "tls.chain_invalid", ci.ChainError, "tls.fix_chain"
	}
	add(ch)
	nm := ck("name", StatusOK, "tls.name_ok", p("host", pr.host))
	if !ci.NameMatch {
		nm.Status, nm.Code, nm.Hint = StatusFail, "tls.name_mismatch", "tls.fix_name"
		nm.Params["sans"] = strings.Join(ci.SANs, ", ")
	}
	add(nm)
	ex := ck("expiry", StatusOK, "tls.expiry_ok", p("days", strconv.Itoa(ci.DaysLeft), "not_after", ci.NotAfter.Format(time.DateOnly)))
	switch {
	case ci.DaysLeft < 0:
		ex.Status, ex.Code, ex.Hint = StatusFail, "tls.expired", "tls.renew"
	case ci.DaysLeft < certFailDays:
		ex.Status, ex.Code, ex.Hint = StatusFail, "tls.expires_soon", "tls.renew"
	case ci.DaysLeft < certWarnDays:
		ex.Status, ex.Code, ex.Hint = StatusWarn, "tls.expires_soon", "tls.renew"
	}
	add(ex)
	return out
}

// tlsaMatches checks one TLSA record against the presented chain (RFC
// 6698, 7671): usages 1 and 3 match the leaf, 0 and 2 any certificate of
// the chain; 0 and 1 also need a valid PKIX chain.
func tlsaMatches(t *TLSA, chain []*x509.Certificate, pkixValid bool) bool {
	if t == nil || len(chain) == 0 {
		return false
	}
	var certs []*x509.Certificate
	switch t.Usage {
	case 1, 3:
		certs = chain[:1]
	case 0, 2:
		certs = chain
	default:
		return false
	}
	if (t.Usage == 0 || t.Usage == 1) && !pkixValid {
		return false
	}
	for _, c := range certs {
		var data []byte
		switch t.Selector {
		case 0:
			data = c.Raw
		case 1:
			data = c.RawSubjectPublicKeyInfo
		default:
			return false
		}
		var sum []byte
		switch t.Matching {
		case 0:
			sum = data
		case 1:
			s := sha256.Sum256(data)
			sum = s[:]
		case 2:
			s := sha512.Sum512(data)
			sum = s[:]
		default:
			return false
		}
		if bytes.Equal(sum, t.Data) {
			return true
		}
	}
	return false
}

func tlsaString(t *TLSA) string {
	return fmt.Sprintf("%d %d %d %s", t.Usage, t.Selector, t.Matching, hex.EncodeToString(t.Data))
}

// checkDNSSEC reports, for information, whether the resolver validated the
// domain's MX answer, and checks TLSA records of the MX hosts against the
// certificates the probes saw. Missing DNSSEC or DANE is not a warning;
// a TLSA record that does not match is a failure, because DANE-validating
// senders will refuse to deliver.
func (r *runner) checkDNSSEC(ctx context.Context, domain string, hosts []mxHost, probes map[string]probe) []Check {
	var out []Check
	ad := Check{Family: FamilyDNSSEC, Name: "dnssec", Target: domain, Status: StatusInfo, Code: "dnssec.not_validated"}
	resp, err := r.res.Query(ctx, domain, TypeMX)
	validated := false
	switch {
	case err != nil:
		ad.Status, ad.Code, ad.Params = StatusUnknown, "dns.error", p("error", err.Error())
	case resp.AD:
		ad.Code, validated = "dnssec.validated", true
	}
	out = append(out, ad)
	for _, h := range hosts {
		name := "_25._tcp." + h.Host
		c := Check{Family: FamilyDNSSEC, Name: "tlsa", Target: h.Host, Status: StatusInfo, Code: "dane.none", Params: p("name", name, "validated", strconv.FormatBool(validated))}
		tr, err := r.res.Query(ctx, name, TypeTLSA)
		if err != nil {
			c.Status, c.Code, c.Params["error"] = StatusUnknown, "dns.error", err.Error()
			out = append(out, c)
			continue
		}
		recs := tr.Of(TypeTLSA)
		if len(recs) == 0 {
			out = append(out, c)
			continue
		}
		var raw []string
		for i, rr := range recs {
			if i == maxTLSAPerHost {
				break
			}
			raw = append(raw, tlsaString(rr.TLSA))
		}
		c.Records = clipRecords(raw)
		pr, ok := probes[h.Host]
		if !ok || len(pr.chain) == 0 {
			c.Status, c.Code = StatusUnknown, "dane.no_certificate"
			out = append(out, c)
			continue
		}
		ci := r.describeCert(pr.chain, h.Host, 0, 0)
		matched := false
		for i, rr := range recs {
			if i == maxTLSAPerHost {
				break
			}
			if tlsaMatches(rr.TLSA, pr.chain, ci != nil && ci.ChainValid && ci.NameMatch) {
				matched = true
			}
		}
		if matched {
			c.Status, c.Code = StatusOK, "dane.match"
		} else {
			c.Status, c.Code, c.Hint = StatusFail, "dane.mismatch", "dane.update"
			if len(pr.chain) > 0 {
				s := sha256.Sum256(pr.chain[0].RawSubjectPublicKeyInfo)
				c.Fix = &Fix{Name: name, Type: "TLSA", Value: "3 1 1 " + hex.EncodeToString(s[:])}
			}
		}
		out = append(out, c)
	}
	return out
}
