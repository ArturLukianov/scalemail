package auth

import (
	"context"
	"net"
	"strings"
)

// fakeDNS answers from maps. Names are written without the trailing dot.
// A name in temp fails temporarily for every record type.
type fakeDNS struct {
	txt  map[string][]string
	a    map[string][]string
	mx   map[string][]string
	temp map[string]bool
}

func newFakeDNS() *fakeDNS {
	return &fakeDNS{txt: map[string][]string{}, a: map[string][]string{}, mx: map[string][]string{}, temp: map[string]bool{}}
}

func (f *fakeDNS) fail(name string) error {
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	if f.temp[name] {
		return &net.DNSError{Err: "server misbehaving", Name: name, IsTemporary: true}
	}
	return nil
}

func notFound(name string) error {
	return &net.DNSError{Err: "no such host", Name: name, IsNotFound: true}
}

func key(name string) string { return strings.TrimSuffix(strings.ToLower(name), ".") }

func (f *fakeDNS) LookupTXT(ctx context.Context, name string) ([]string, error) {
	if err := f.fail(name); err != nil {
		return nil, err
	}
	if v, ok := f.txt[key(name)]; ok {
		return v, nil
	}
	return nil, notFound(name)
}

func (f *fakeDNS) LookupMX(ctx context.Context, name string) ([]*net.MX, error) {
	if err := f.fail(name); err != nil {
		return nil, err
	}
	v, ok := f.mx[key(name)]
	if !ok {
		return nil, notFound(name)
	}
	var out []*net.MX
	for _, h := range v {
		out = append(out, &net.MX{Host: h + ".", Pref: 10})
	}
	return out, nil
}

func (f *fakeDNS) LookupIPAddr(ctx context.Context, host string) ([]net.IPAddr, error) {
	if err := f.fail(host); err != nil {
		return nil, err
	}
	v, ok := f.a[key(host)]
	if !ok {
		return nil, notFound(host)
	}
	var out []net.IPAddr
	for _, s := range v {
		out = append(out, net.IPAddr{IP: net.ParseIP(s)})
	}
	return out, nil
}

func (f *fakeDNS) LookupAddr(ctx context.Context, addr string) ([]string, error) {
	return nil, notFound(addr)
}
