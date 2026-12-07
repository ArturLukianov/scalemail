package posture

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
	"sync"
	"testing"
)

// fakeDNS answers from a table. Names without the trailing dot.
type fakeDNS struct {
	mu      sync.Mutex
	rr      map[string][]RR // "name/type"
	nx      map[string]bool
	fail    map[string]bool // SERVFAIL for every type
	ad      bool
	queries int
}

func newFake() *fakeDNS {
	return &fakeDNS{rr: map[string][]RR{}, nx: map[string]bool{}, fail: map[string]bool{}}
}

func fk(name string, t uint16) string {
	return strings.ToLower(strings.TrimSuffix(name, ".")) + "/" + fmt.Sprint(t)
}

func (f *fakeDNS) txt(name string, vals ...string) *fakeDNS {
	for _, v := range vals {
		f.rr[fk(name, TypeTXT)] = append(f.rr[fk(name, TypeTXT)], RR{Name: name, Type: TypeTXT, Text: v})
	}
	return f
}

func (f *fakeDNS) a(name string, ips ...string) *fakeDNS {
	for _, s := range ips {
		ip := netip.MustParseAddr(s)
		t := TypeA
		if ip.Is6() {
			t = TypeAAAA
		}
		f.rr[fk(name, t)] = append(f.rr[fk(name, t)], RR{Name: name, Type: t, IP: ip})
	}
	return f
}

func (f *fakeDNS) mx(name string, pref uint16, host string) *fakeDNS {
	f.rr[fk(name, TypeMX)] = append(f.rr[fk(name, TypeMX)], RR{Name: name, Type: TypeMX, Host: host, Pref: pref})
	return f
}

func (f *fakeDNS) cname(name, target string) *fakeDNS {
	f.rr[fk(name, TypeCNAME)] = []RR{{Name: name, Type: TypeCNAME, Host: target}}
	return f
}

func (f *fakeDNS) ptr(ip, host string) *fakeDNS {
	name := ReverseName(netip.MustParseAddr(ip))
	f.rr[fk(name, TypePTR)] = append(f.rr[fk(name, TypePTR)], RR{Name: name, Type: TypePTR, Host: host})
	return f
}

func (f *fakeDNS) tlsa(name string, t *TLSA) *fakeDNS {
	f.rr[fk(name, TypeTLSA)] = append(f.rr[fk(name, TypeTLSA)], RR{Name: name, Type: TypeTLSA, TLSA: t})
	return f
}

func (f *fakeDNS) Query(ctx context.Context, name string, t uint16) (Response, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.queries++
	n := strings.ToLower(strings.TrimSuffix(name, "."))
	if f.fail[n] {
		return Response{Rcode: RcodeServFail}, fmt.Errorf("%w: %s: rcode 2", ErrDNS, n)
	}
	if f.nx[n] {
		return Response{Rcode: RcodeNXDomain, AD: f.ad}, nil
	}
	return Response{Rcode: RcodeSuccess, AD: f.ad, Answer: append([]RR(nil), f.rr[fk(n, t)]...)}, nil
}

func newTestRunner(f *fakeDNS) *runner {
	g, _ := NewGuard(nil)
	return &runner{res: f, guard: g, ehlo: "posture.test"}
}

// find returns the check with the given name (and target, when given).
func find(t *testing.T, cs []Check, name string, target ...string) Check {
	t.Helper()
	for _, c := range cs {
		if c.Name == name && (len(target) == 0 || c.Target == target[0]) {
			return c
		}
	}
	t.Fatalf("no check %q %v in %+v", name, target, cs)
	return Check{}
}

func expect(t *testing.T, c Check, st Status, code string) {
	t.Helper()
	if c.Status != st || c.Code != code {
		t.Errorf("%s/%s %s: got %s %s %v, want %s %s", c.Family, c.Name, c.Target, c.Status, c.Code, c.Params, st, code)
	}
}
