package config

import (
	"fmt"
	"net"
	"net/mail"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// Posture configures the checks of the organisation's own mail domains
// (SPF, DKIM, DMARC, MX, TLS, MTA-STS, TLS-RPT, DNSSEC/DANE, reverse DNS)
// and the intake of DMARC aggregate and TLS reports sent to us. Every
// target is derived from this block and the own domains, never from mail.
type Posture struct {
	// Enabled defaults to true when policy.local_domains is set.
	Enabled *bool `yaml:"enabled"`
	// Interval between scheduled runs; default 1h, at least 5m.
	Interval time.Duration `yaml:"interval"`
	// DomainTimeout bounds one domain's checks; default 90s.
	DomainTimeout time.Duration `yaml:"domain_timeout"`
	// Resolver is host:port of the DNS server to ask; empty means the first
	// nameserver of /etc/resolv.conf.
	Resolver string `yaml:"resolver"`
	// OutboundIPs are the addresses this deployment sends mail from (SPF
	// authorisation, PTR, DNSBL).
	OutboundIPs []string `yaml:"outbound_ips"`
	// Endpoints are extra TLS services to check (submission, IMAPS, the
	// console behind its proxy).
	Endpoints []PostureEndpoint `yaml:"endpoints"`
	// ExtraCAFile is a PEM bundle trusted besides the system roots.
	ExtraCAFile string `yaml:"extra_ca_file"`
	// AllowPrivateCIDRs lets the checks connect to these private ranges
	// (the lab network). Loopback outside them and link-local stay refused.
	AllowPrivateCIDRs []string `yaml:"allow_private_cidrs"`
	// DNSBLZones are blocklist zones the outbound IPs are looked up in.
	// Off unless set: every lookup tells the zone's operator our addresses.
	DNSBLZones []string `yaml:"dnsbl_zones"`
	// EHLOName is the name the SMTP probe introduces itself with; default
	// the host name.
	EHLOName string         `yaml:"ehlo_name"`
	Reports  PostureReports `yaml:"reports"`
}

// PostureEndpoint is one extra TLS service.
type PostureEndpoint struct {
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
	// StartTLS is smtp, imap or none (TLS from the first byte); default
	// smtp for 25 and 587, imap for 143, none otherwise.
	StartTLS string `yaml:"starttls"`
}

// PostureReports says where DMARC aggregate and TLS reports arrive.
type PostureReports struct {
	// Addresses receive the reports (the rua= targets of the own records).
	Addresses []string `yaml:"addresses"`
	// Deliver: false accepts the report mail and discards it after
	// parsing, when every recipient is a report address. Default true.
	Deliver *bool `yaml:"deliver"`
}

// IsEnabled says whether posture checks run.
func (p Posture) IsEnabled(localDomains []string) bool {
	if p.Enabled != nil {
		return *p.Enabled
	}
	return len(localDomains) > 0
}

// DeliverReports is Reports.Deliver with its default.
func (p Posture) DeliverReports() bool { return p.Reports.Deliver == nil || *p.Reports.Deliver }

// StartTLSMode is StartTLS with its default for the port.
func (e PostureEndpoint) StartTLSMode() string {
	if e.StartTLS != "" {
		return e.StartTLS
	}
	switch e.Port {
	case 25, 587:
		return "smtp"
	case 143:
		return "imap"
	}
	return "none"
}

// Posture defaults.
const (
	DefaultPostureInterval      = time.Hour
	DefaultPostureDomainTimeout = 90 * time.Second
	minPostureInterval          = 5 * time.Minute
	maxPostureList              = 32
)

func (p *Posture) applyDefaults() {
	if p.Interval == 0 {
		p.Interval = DefaultPostureInterval
	}
	if p.DomainTimeout == 0 {
		p.DomainTimeout = DefaultPostureDomainTimeout
	}
	for i := range p.Reports.Addresses {
		p.Reports.Addresses[i] = strings.ToLower(strings.TrimSpace(p.Reports.Addresses[i]))
	}
	for i := range p.DNSBLZones {
		p.DNSBLZones[i] = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.DNSBLZones[i]), "."))
	}
	for i := range p.Endpoints {
		p.Endpoints[i].Host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p.Endpoints[i].Host), "."))
	}
}

// validHost is a DNS name of letters, digits, hyphens and dots.
func validHost(h string) bool {
	if h == "" || len(h) > 253 || strings.HasPrefix(h, ".") || strings.Contains(h, "..") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, c := range label {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

func (p Posture) validate(fail func(string, ...any)) {
	if p.Interval < minPostureInterval {
		fail("posture.interval must be at least %v, got %v", minPostureInterval, p.Interval)
	}
	if p.DomainTimeout < 5*time.Second || p.DomainTimeout > 10*time.Minute {
		fail("posture.domain_timeout must be between 5s and 10m, got %v", p.DomainTimeout)
	}
	if p.Resolver != "" {
		host, port, err := net.SplitHostPort(p.Resolver)
		if err != nil {
			fail("posture.resolver: %q is not host:port", p.Resolver)
		} else if _, err := netip.ParseAddr(host); err != nil {
			fail("posture.resolver: %q must be an IP address", host)
		} else if n, err := strconv.Atoi(port); err != nil || n < 1 || n > 65535 {
			fail("posture.resolver: bad port %q", port)
		}
	}
	for _, s := range p.OutboundIPs {
		if _, err := netip.ParseAddr(s); err != nil {
			fail("posture.outbound_ips: %q is not an IP address", s)
		}
	}
	for _, s := range p.AllowPrivateCIDRs {
		if _, err := netip.ParsePrefix(s); err != nil {
			fail("posture.allow_private_cidrs: %q is not a CIDR range", s)
		}
	}
	for i, e := range p.Endpoints {
		where := fmt.Sprintf("posture.endpoints[%d]", i)
		if !validHost(e.Host) {
			if _, err := netip.ParseAddr(e.Host); err != nil {
				fail("%s: host %q is not a host name", where, e.Host)
			}
		}
		if e.Port < 1 || e.Port > 65535 {
			fail("%s: port %d is out of range", where, e.Port)
		}
		switch e.StartTLS {
		case "", "smtp", "imap", "none":
		default:
			fail("%s: starttls %q is not smtp, imap or none", where, e.StartTLS)
		}
	}
	for _, z := range p.DNSBLZones {
		if !validHost(z) || !strings.Contains(z, ".") {
			fail("posture.dnsbl_zones: %q is not a DNS zone", z)
		}
	}
	for _, a := range p.Reports.Addresses {
		if ad, err := mail.ParseAddress(a); err != nil || ad.Address != a || !strings.Contains(a, "@") {
			fail("posture.reports.addresses: %q is not a plain address", a)
		}
	}
	for name, n := range map[string]int{
		"outbound_ips": len(p.OutboundIPs), "endpoints": len(p.Endpoints), "dnsbl_zones": len(p.DNSBLZones),
		"allow_private_cidrs": len(p.AllowPrivateCIDRs), "reports.addresses": len(p.Reports.Addresses),
	} {
		if n > maxPostureList {
			fail("posture.%s: at most %d entries", name, maxPostureList)
		}
	}
}
