package posture

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"golang.org/x/net/dns/dnsmessage"
)

// The checks ask one configured DNS server directly instead of going
// through net.Resolver: they need what the standard library hides (the AD
// bit, TLSA records, NXDOMAIN against an empty answer for SPF void lookups,
// whether an MX target is a CNAME).

// Record types the checks ask for.
const (
	TypeA     = uint16(dnsmessage.TypeA)
	TypeAAAA  = uint16(dnsmessage.TypeAAAA)
	TypeCNAME = uint16(dnsmessage.TypeCNAME)
	TypeMX    = uint16(dnsmessage.TypeMX)
	TypeTXT   = uint16(dnsmessage.TypeTXT)
	TypePTR   = uint16(dnsmessage.TypePTR)
	TypeTLSA  = uint16(52)
)

// Response codes.
const (
	RcodeSuccess  = 0
	RcodeServFail = 2
	RcodeNXDomain = 3
)

// RR is one answer record, decoded as far as the checks need.
type RR struct {
	Name string // lower case, without the trailing dot
	Type uint16
	// Text: TXT strings joined; Host: MX, CNAME or PTR target without the
	// trailing dot.
	Text string
	Host string
	Pref uint16
	IP   netip.Addr
	TLSA *TLSA
}

// TLSA is a DANE record (RFC 6698).
type TLSA struct {
	Usage, Selector, Matching uint8
	Data                      []byte
}

// Response is the answer to one question.
type Response struct {
	Rcode  int
	AD     bool // the resolver validated the answer with DNSSEC
	Answer []RR
}

// Of returns the answers of one type for the name asked (after following
// CNAMEs inside the answer).
func (r Response) Of(t uint16) []RR {
	var out []RR
	for _, rr := range r.Answer {
		if rr.Type == t {
			out = append(out, rr)
		}
	}
	return out
}

// Void says the lookup found nothing: NXDOMAIN or an empty answer.
func (r Response) Void(t uint16) bool {
	return r.Rcode == RcodeNXDomain || (r.Rcode == RcodeSuccess && len(r.Of(t)) == 0)
}

// Resolver answers DNS questions. A transport failure or a SERVFAIL is an
// error; NXDOMAIN is a Response with Rcode 3.
type Resolver interface {
	Query(ctx context.Context, name string, qtype uint16) (Response, error)
}

// ErrDNS is wrapped by temporary DNS failures.
var ErrDNS = errors.New("DNS lookup failed")

// Client is a stub resolver for one server, over UDP with a fallback to
// TCP when the answer is truncated.
type Client struct {
	Server  string // host:port
	Timeout time.Duration
	Tries   int
}

// maxDNSMessage bounds what is read from the server (TCP answers carry a
// length up to 64 KiB; EDNS UDP answers are asked for at most 4096 bytes).
const maxDNSMessage = 65535

// NewClient returns a client for server ("" means the first nameserver of
// /etc/resolv.conf, or 127.0.0.1:53).
func NewClient(server string) *Client {
	if server == "" {
		server = systemNameserver("/etc/resolv.conf")
	}
	return &Client{Server: server, Timeout: 3 * time.Second, Tries: 2}
}

func systemNameserver(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return "127.0.0.1:53"
	}
	defer f.Close()
	sc := bufio.NewScanner(io.LimitReader(f, 64<<10))
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) >= 2 && fields[0] == "nameserver" {
			if a, err := netip.ParseAddr(fields[1]); err == nil {
				return netip.AddrPortFrom(a.WithZone(""), 53).String()
			}
		}
	}
	return "127.0.0.1:53"
}

func (c *Client) Query(ctx context.Context, name string, qtype uint16) (Response, error) {
	fqdn := strings.TrimSuffix(name, ".") + "."
	qn, err := dnsmessage.NewName(fqdn)
	if err != nil {
		return Response{}, fmt.Errorf("%w: bad name %q", ErrDNS, name)
	}
	var idb [2]byte
	_, _ = rand.Read(idb[:])
	id := binary.BigEndian.Uint16(idb[:])
	msg := dnsmessage.Message{
		// AD in a query asks the resolver to report whether it validated
		// (RFC 6840 section 5.7), without asking for the signatures.
		Header:    dnsmessage.Header{ID: id, RecursionDesired: true, AuthenticData: true},
		Questions: []dnsmessage.Question{{Name: qn, Type: dnsmessage.Type(qtype), Class: dnsmessage.ClassINET}},
	}
	var opt dnsmessage.ResourceHeader
	if err := opt.SetEDNS0(4096, dnsmessage.RCodeSuccess, false); err == nil {
		msg.Additionals = []dnsmessage.Resource{{Header: opt, Body: &dnsmessage.OPTResource{}}}
	}
	packed, err := msg.Pack()
	if err != nil {
		return Response{}, fmt.Errorf("%w: %v", ErrDNS, err)
	}
	tries := max(c.Tries, 1)
	var lastErr error
	for range tries {
		raw, err := c.exchange(ctx, "udp", packed)
		if err == nil {
			var resp Response
			var truncated bool
			resp, truncated, err = parseResponse(raw, id, qn, dnsmessage.Type(qtype))
			if err == nil && truncated {
				raw, err = c.exchange(ctx, "tcp", packed)
				if err == nil {
					resp, _, err = parseResponse(raw, id, qn, dnsmessage.Type(qtype))
				}
			}
			if err == nil {
				if resp.Rcode != RcodeSuccess && resp.Rcode != RcodeNXDomain {
					return resp, fmt.Errorf("%w: %s %s: rcode %d", ErrDNS, strings.TrimSuffix(fqdn, "."), typeName(qtype), resp.Rcode)
				}
				return resp, nil
			}
		}
		lastErr = err
		if ctx.Err() != nil {
			break
		}
	}
	return Response{}, fmt.Errorf("%w: %s %s: %v", ErrDNS, strings.TrimSuffix(fqdn, "."), typeName(qtype), lastErr)
}

func (c *Client) exchange(ctx context.Context, network string, packed []byte) ([]byte, error) {
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = 3 * time.Second
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(ctx, network, c.Server)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	if network == "tcp" {
		buf := make([]byte, 2+len(packed))
		binary.BigEndian.PutUint16(buf, uint16(len(packed)))
		copy(buf[2:], packed)
		if _, err := conn.Write(buf); err != nil {
			return nil, err
		}
		var lb [2]byte
		if _, err := io.ReadFull(conn, lb[:]); err != nil {
			return nil, err
		}
		out := make([]byte, binary.BigEndian.Uint16(lb[:]))
		_, err := io.ReadFull(conn, out)
		return out, err
	}
	if _, err := conn.Write(packed); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	for {
		n, err := conn.Read(buf)
		if err != nil {
			return nil, err
		}
		// A reply with another ID is somebody else's (or forged): wait on.
		if n >= 2 && binary.BigEndian.Uint16(buf) == binary.BigEndian.Uint16(packed) {
			return buf[:n], nil
		}
	}
}

func parseResponse(raw []byte, id uint16, qn dnsmessage.Name, qt dnsmessage.Type) (Response, bool, error) {
	if len(raw) > maxDNSMessage {
		return Response{}, false, errors.New("answer too large")
	}
	var p dnsmessage.Parser
	h, err := p.Start(raw)
	if err != nil {
		return Response{}, false, err
	}
	if h.ID != id || !h.Response {
		return Response{}, false, errors.New("answer does not match the question")
	}
	qs, err := p.AllQuestions()
	if err != nil {
		return Response{}, false, err
	}
	if len(qs) != 1 || !strings.EqualFold(qs[0].Name.String(), qn.String()) || qs[0].Type != qt {
		return Response{}, false, errors.New("answer is for another question")
	}
	resp := Response{Rcode: int(h.RCode), AD: h.AuthenticData}
	if h.Truncated {
		return resp, true, nil
	}
	// Follow the CNAME chain inside the answer so that Of returns only
	// records that belong to the name asked.
	want := map[string]bool{lower(qn.String()): true}
	for range 64 {
		rh, err := p.AnswerHeader()
		if errors.Is(err, dnsmessage.ErrSectionDone) {
			break
		}
		if err != nil {
			return Response{}, false, err
		}
		owner := lower(rh.Name.String())
		if !want[owner] || rh.Class != dnsmessage.ClassINET {
			if err := p.SkipAnswer(); err != nil {
				return Response{}, false, err
			}
			continue
		}
		rr := RR{Name: strings.TrimSuffix(owner, "."), Type: uint16(rh.Type)}
		switch rh.Type {
		case dnsmessage.TypeA:
			b, err := p.AResource()
			if err != nil {
				return Response{}, false, err
			}
			rr.IP = netip.AddrFrom4(b.A)
		case dnsmessage.TypeAAAA:
			b, err := p.AAAAResource()
			if err != nil {
				return Response{}, false, err
			}
			rr.IP = netip.AddrFrom16(b.AAAA)
		case dnsmessage.TypeCNAME:
			b, err := p.CNAMEResource()
			if err != nil {
				return Response{}, false, err
			}
			rr.Host = strings.TrimSuffix(lower(b.CNAME.String()), ".")
			want[lower(b.CNAME.String())] = true
		case dnsmessage.TypeMX:
			b, err := p.MXResource()
			if err != nil {
				return Response{}, false, err
			}
			rr.Host, rr.Pref = strings.TrimSuffix(lower(b.MX.String()), "."), b.Pref
		case dnsmessage.TypePTR:
			b, err := p.PTRResource()
			if err != nil {
				return Response{}, false, err
			}
			rr.Host = strings.TrimSuffix(lower(b.PTR.String()), ".")
		case dnsmessage.TypeTXT:
			b, err := p.TXTResource()
			if err != nil {
				return Response{}, false, err
			}
			rr.Text = strings.Join(b.TXT, "")
		case dnsmessage.Type(TypeTLSA):
			b, err := p.UnknownResource()
			if err != nil {
				return Response{}, false, err
			}
			if len(b.Data) < 3 {
				continue
			}
			rr.TLSA = &TLSA{Usage: b.Data[0], Selector: b.Data[1], Matching: b.Data[2], Data: append([]byte(nil), b.Data[3:]...)}
		default:
			if err := p.SkipAnswer(); err != nil {
				return Response{}, false, err
			}
			continue
		}
		resp.Answer = append(resp.Answer, rr)
	}
	return resp, false, nil
}

func lower(s string) string { return strings.ToLower(s) }

func typeName(t uint16) string {
	switch t {
	case TypeTLSA:
		return "TLSA"
	}
	return strings.TrimPrefix(dnsmessage.Type(t).String(), "Type")
}

// ReverseName is the in-addr.arpa or ip6.arpa name of an address.
func ReverseName(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is4() {
		b := ip.As4()
		return fmt.Sprintf("%d.%d.%d.%d.in-addr.arpa", b[3], b[2], b[1], b[0])
	}
	b := ip.As16()
	var sb strings.Builder
	for i := len(b) - 1; i >= 0; i-- {
		fmt.Fprintf(&sb, "%x.%x.", b[i]&0xf, b[i]>>4)
	}
	sb.WriteString("ip6.arpa")
	return sb.String()
}

// reversedLabels is the address in DNSBL query order, without a suffix.
func reversedLabels(ip netip.Addr) string {
	return strings.TrimSuffix(strings.TrimSuffix(ReverseName(ip), "in-addr.arpa"), "ip6.arpa")
}
