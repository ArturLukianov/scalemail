package pagecheck

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// The fetcher talks to servers named by attackers. Every connection goes
// to an address that was checked: the host name is resolved here, each
// address is checked, and the dialer connects to the checked address, not
// to the name, so a second DNS answer (rebinding) cannot change where it
// goes. The dialer's Control hook checks the socket address once more just
// before connect, which also covers anything that reaches the dialer some
// other way. Redirects are followed by hand, each hop through the same
// dialer.

// Resolver is the part of net.Resolver the fetcher uses; tests replace it.
type Resolver interface {
	LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error)
}

var (
	ErrBlockedAddress = errors.New("address not allowed")
	errBlockedPort    = errors.New("port not allowed")
	errScheme         = errors.New("only http and https are fetched")
	errTooManyHops    = errors.New("too many redirects")
	errContentType    = errors.New("content type not analysed")
)

// blockedPrefixes are refused besides what netip classifies as loopback,
// private, link-local, multicast or unspecified.
var blockedPrefixes = mustPrefixes(
	"0.0.0.0/8",         // "this network"
	"100.64.0.0/10",     // carrier-grade NAT
	"192.0.0.0/24",      // IETF protocol assignments
	"192.0.2.0/24",      // documentation
	"198.18.0.0/15",     // benchmarking
	"198.51.100.0/24",   // documentation
	"203.0.113.0/24",    // documentation
	"240.0.0.0/4",       // reserved, and broadcast
	"::/96",             // IPv4-compatible (deprecated)
	"64:ff9b::/96",      // NAT64, reaches IPv4 inside
	"64:ff9b:1::/48",    // local NAT64
	"100::/64",          // discard
	"2001::/32",         // Teredo, reaches IPv4 inside
	"2001:db8::/32",     // documentation
	"2002::/16",         // 6to4, reaches IPv4 inside
	"fec0::/10",         // site-local (deprecated)
	"fd00:ec2::254/128", // AWS metadata over IPv6
)

// neverAllowed cannot be opened by allow_private_cidrs: cloud metadata
// services live there (169.254.169.254, fd00:ec2::254).
var neverAllowed = mustPrefixes("169.254.0.0/16", "fe80::/10", "fd00:ec2::254/128")

func mustPrefixes(ss ...string) []netip.Prefix {
	out := make([]netip.Prefix, len(ss))
	for i, s := range ss {
		out[i] = netip.MustParsePrefix(s)
	}
	return out
}

// guard decides which addresses and ports may be connected to.
type guard struct {
	allow []netip.Prefix
	ports map[int]bool
}

func newGuard(allowCIDRs []string, ports []int) (*guard, error) {
	g := &guard{ports: map[int]bool{}}
	for _, s := range allowCIDRs {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return nil, err
		}
		g.allow = append(g.allow, p.Masked())
	}
	for _, p := range ports {
		g.ports[p] = true
	}
	return g, nil
}

func inAny(ip netip.Addr, ps []netip.Prefix) bool {
	for _, p := range ps {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

// checkIP returns nil for an address that may be connected to.
func (g *guard) checkIP(ip netip.Addr) error {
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
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() ||
		ip.IsInterfaceLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() || !ip.IsGlobalUnicast() ||
		inAny(ip, blockedPrefixes) {
		return fmt.Errorf("%w: %s is not a public address", ErrBlockedAddress, ip)
	}
	return nil
}

func (g *guard) checkPort(p int) error {
	if !g.ports[p] {
		return fmt.Errorf("%w: %d", errBlockedPort, p)
	}
	return nil
}

// control runs on the socket just before connect, with the numeric
// address the kernel will connect to.
func (g *guard) control(network, address string, _ syscall.RawConn) error {
	ap, err := netip.ParseAddrPort(address)
	if err != nil {
		return fmt.Errorf("%w: %q", ErrBlockedAddress, address)
	}
	if err := g.checkIP(ap.Addr()); err != nil {
		return err
	}
	return g.checkPort(int(ap.Port()))
}

// Fetcher fetches pages safely. It is safe for concurrent use.
type Fetcher struct {
	guard     *guard
	resolver  Resolver
	dialer    *net.Dialer
	client    *http.Client
	userAgent string
	maxHops   int
}

func newFetcher(c Config, r Resolver) (*Fetcher, error) {
	g, err := newGuard(c.AllowPrivateCIDRs, c.AllowedPorts)
	if err != nil {
		return nil, err
	}
	if r == nil {
		r = net.DefaultResolver
	}
	f := &Fetcher{
		guard:     g,
		resolver:  r,
		dialer:    &net.Dialer{Timeout: 5 * time.Second, Control: g.control},
		userAgent: c.UserAgent,
		maxHops:   c.MaxRedirects,
	}
	tr := &http.Transport{
		Proxy:                  nil, // never through a proxy from the environment: it would dial for us
		DialContext:            f.dial,
		DisableKeepAlives:      true,
		ForceAttemptHTTP2:      false,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  c.FetchTimeout,
		MaxResponseHeaderBytes: 64 << 10,
		DisableCompression:     false,
	}
	f.client = &http.Client{
		Transport: tr,
		Jar:       nil, // no cookies, ever
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse // followed by hand in get
		},
	}
	return f, nil
}

// dial connects to a checked address of host:port.
func (f *Fetcher) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		return nil, err
	}
	if err := f.guard.checkPort(port); err != nil {
		return nil, err
	}
	var ips []netip.Addr
	if ip, err := netip.ParseAddr(strings.Trim(host, "[]")); err == nil {
		ips = []netip.Addr{ip}
	} else {
		addrs, err := f.resolver.LookupIPAddr(ctx, host)
		if err != nil {
			return nil, err
		}
		for _, a := range addrs {
			if ip, ok := netip.AddrFromSlice(a.IP); ok {
				ips = append(ips, ip)
			}
		}
	}
	// Every address must pass: a name that resolves to one public and one
	// private address is refused as a whole, so that the order of answers
	// cannot be used to reach the private one.
	if len(ips) == 0 {
		return nil, fmt.Errorf("%s: no address", host)
	}
	for _, ip := range ips {
		if err := f.guard.checkIP(ip); err != nil {
			return nil, err
		}
	}
	var lastErr error
	for _, ip := range ips[:min(len(ips), 4)] {
		c, err := f.dialer.DialContext(ctx, network, netip.AddrPortFrom(ip.Unmap(), uint16(port)).String())
		if err == nil {
			return c, nil
		}
		lastErr = err
	}
	return nil, lastErr
}

// Result is one fetched page.
type Result struct {
	URL         string
	FinalURL    string
	Chain       []string // every URL requested, the first and the final included
	Status      int
	ContentType string
	Body        []byte
	Truncated   bool
	Err         error
}

// OK reports whether there is a page to analyse.
func (r *Result) OK() bool { return r.Err == nil && r.Status == http.StatusOK }

// pageTypes are analysed; anything else (downloads, images) is not kept.
var pageTypes = map[string]bool{"text/html": true, "application/xhtml+xml": true, "text/plain": true}

// scriptTypes are accepted for external scripts (fetch_scripts).
var scriptTypes = map[string]bool{
	"application/javascript": true, "text/javascript": true, "application/x-javascript": true,
	"application/ecmascript": true, "text/plain": true,
}

// fetch GETs raw following redirects by hand, each hop checked, and keeps
// the body only for the given content types.
func (f *Fetcher) fetch(ctx context.Context, raw string, maxBytes int64, types map[string]bool) *Result {
	res := &Result{URL: raw}
	u, err := url.Parse(raw)
	if err != nil {
		res.Err = err
		return res
	}
	for hop := 0; ; hop++ {
		// user@host URLs hide the real host behind a fake one; the user
		// part is never sent.
		u.User = nil
		if err := checkURL(u, f.guard); err != nil {
			res.Err = err
			return res
		}
		res.Chain = append(res.Chain, u.String())
		resp, err := f.get(ctx, u)
		if err != nil {
			res.Err = err
			return res
		}
		res.Status = resp.StatusCode
		if loc := resp.Header.Get("Location"); resp.StatusCode >= 300 && resp.StatusCode < 400 && loc != "" {
			resp.Body.Close()
			if hop >= f.maxHops {
				res.Err = errTooManyHops
				return res
			}
			next, err := u.Parse(loc)
			if err != nil {
				res.Err = err
				return res
			}
			u = next
			continue
		}
		res.FinalURL = u.String()
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return res
		}
		ct := resp.Header.Get("Content-Type")
		mt, _, _ := mime.ParseMediaType(ct)
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
		if err != nil && len(body) == 0 {
			res.Err = err
			return res
		}
		if int64(len(body)) > maxBytes {
			body, res.Truncated = body[:maxBytes], true
		}
		if mt == "" {
			mt, _, _ = mime.ParseMediaType(http.DetectContentType(body))
		}
		res.ContentType = mt
		if !types[mt] {
			res.Err = fmt.Errorf("%w: %s", errContentType, clip(mt, 60))
			return res
		}
		res.Body = body
		return res
	}
}

func (f *Fetcher) get(ctx context.Context, u *url.URL) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", f.userAgent)
	req.Header.Set("Accept", "text/html,application/xhtml+xml;q=0.9,text/plain;q=0.8")
	req.Header.Set("Accept-Language", "en")
	return f.client.Do(req)
}

// checkURL refuses what is never fetched before any connection: other
// schemes, ports outside the list.
func checkURL(u *url.URL, g *guard) error {
	if u.Scheme != "http" && u.Scheme != "https" {
		return errScheme
	}
	if u.Hostname() == "" {
		return errors.New("URL without host")
	}
	port := 80
	if u.Scheme == "https" {
		port = 443
	}
	if p := u.Port(); p != "" {
		n, err := strconv.Atoi(p)
		if err != nil {
			return errBlockedPort
		}
		port = n
	}
	return g.checkPort(port)
}

func clip(s string, n int) string {
	if len(s) > n {
		return strings.ToValidUTF8(s[:n], "") + "..."
	}
	return s
}

func parseURL(s string) (*url.URL, error) { return url.Parse(s) }
