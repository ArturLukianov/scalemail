package posture

import (
	"context"
	"crypto/x509"
	"net/netip"
	"strings"
	"sync"
)

// Endpoint is an extra TLS service to check.
type Endpoint struct {
	Host string
	Port int
	Mode string // smtp, imap or none
}

// runner holds what one run needs; it is built once and is read-only.
type runner struct {
	res         Resolver
	guard       *Guard
	roots       *x509.CertPool
	outbound    []netip.Addr
	dkim        []DKIMKey
	endpoints   []Endpoint
	dnsbl       []string
	reportAddrs []string
	ehlo        string
	stsPort     int // tests only: where the MTA-STS policy fetch connects instead of 443
}

// maxParallelProbes bounds concurrent TLS connections of one domain.
const maxParallelProbes = 4

// shared are the checks that belong to the deployment rather than to one
// domain (reverse DNS and DNSBL of the outbound addresses, extra
// endpoints). They are made once per run and shown with every domain.
func (r *runner) shared(ctx context.Context) []Check {
	out := r.checkPTR(ctx)
	if len(r.dnsbl) > 0 {
		out = append(out, r.checkDNSBL(ctx)...)
	}
	probes := make([]probe, len(r.endpoints))
	var wg sync.WaitGroup
	sem := make(chan struct{}, maxParallelProbes)
	for i, e := range r.endpoints {
		wg.Add(1)
		go func() {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			probes[i] = r.probeTLS(ctx, e.Host, e.Port, e.Mode)
		}()
	}
	wg.Wait()
	for _, pr := range probes {
		out = append(out, r.tlsChecks(pr)...)
	}
	return out
}

// domain runs every check of one domain.
func (r *runner) domain(ctx context.Context, domain string) []Check {
	var out []Check
	out = append(out, r.checkSPF(ctx, domain)...)
	out = append(out, r.checkDKIM(ctx, domain)...)
	out = append(out, r.checkDMARC(ctx, domain)...)
	mx, hosts, null := r.checkMX(ctx, domain)
	out = append(out, mx...)
	if !null {
		probes := map[string]probe{}
		var mu sync.Mutex
		var wg sync.WaitGroup
		sem := make(chan struct{}, maxParallelProbes)
		for _, h := range hosts {
			if len(h.Addrs) == 0 {
				continue
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				sem <- struct{}{}
				defer func() { <-sem }()
				pr := r.probeTLS(ctx, h.Host, 25, "smtp")
				mu.Lock()
				probes[h.Host] = pr
				mu.Unlock()
			}()
		}
		wg.Wait()
		for _, h := range hosts {
			if pr, ok := probes[h.Host]; ok {
				out = append(out, r.tlsChecks(pr)...)
			}
		}
		out = append(out, r.checkMTASTS(ctx, domain, hosts)...)
		out = append(out, r.checkTLSRPT(ctx, domain)...)
		out = append(out, r.checkDNSSEC(ctx, domain, hosts, probes)...)
	} else {
		out = append(out, r.checkTLSRPT(ctx, domain)...)
	}
	if ctx.Err() != nil {
		for i := range out {
			if out[i].Status == StatusUnknown && out[i].Code == "dns.error" {
				out[i].Code = "check.timeout"
			}
		}
	}
	for i := range out {
		out[i].Target = strings.ToLower(out[i].Target)
	}
	return out
}
