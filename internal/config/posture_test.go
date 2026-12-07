package config

import (
	"strings"
	"testing"
	"time"
)

func TestPostureDefaults(t *testing.T) {
	cfg, err := Parse([]byte("policy:\n  local_domains: [corp.test]\n"))
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Posture
	if !p.IsEnabled(cfg.Policy.LocalDomains) || p.Interval != time.Hour || p.DomainTimeout != DefaultPostureDomainTimeout || !p.DeliverReports() {
		t.Errorf("defaults: %+v", p)
	}
	if len(p.DNSBLZones) != 0 {
		t.Error("DNSBL must be off by default")
	}
	cfg, err = Parse([]byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Posture.IsEnabled(nil) {
		t.Error("enabled without own domains")
	}
	if (PostureEndpoint{Port: 587}).StartTLSMode() != "smtp" || (PostureEndpoint{Port: 993}).StartTLSMode() != "none" ||
		(PostureEndpoint{Port: 143}).StartTLSMode() != "imap" || (PostureEndpoint{Port: 25, StartTLS: "none"}).StartTLSMode() != "none" {
		t.Error("starttls defaults")
	}
}

func TestPostureValid(t *testing.T) {
	cfg, err := Parse([]byte(`
policy:
  local_domains: [corp.test]
posture:
  interval: 30m
  resolver: 10.77.0.53:53
  outbound_ips: [10.77.0.10, "2001:db8::1"]
  endpoints:
    - {host: Mail.Corp.Test., port: 587}
    - {host: imap.corp.test, port: 993, starttls: none}
  allow_private_cidrs: [10.77.0.0/24]
  dnsbl_zones: [Zen.Example.]
  reports:
    addresses: [Dmarc-Reports@corp.test]
    deliver: false
plugins:
  - {name: reports, type: builtin, builtin: reports, phase: network}
`))
	if err != nil {
		t.Fatal(err)
	}
	p := cfg.Posture
	if p.Endpoints[0].Host != "mail.corp.test" || p.DNSBLZones[0] != "zen.example" || p.Reports.Addresses[0] != "dmarc-reports@corp.test" || p.DeliverReports() {
		t.Errorf("not normalised: %+v", p)
	}
}

func TestPostureInvalid(t *testing.T) {
	_, err := Parse([]byte(`
posture:
  interval: 1m
  domain_timeout: 1h
  resolver: dns.example
  outbound_ips: [10.0.0.300]
  endpoints:
    - {host: "bad host", port: 0, starttls: pop3}
  allow_private_cidrs: [10.0.0.0]
  dnsbl_zones: [nodot]
  reports:
    addresses: ["Name <a@b.test>"]
`))
	if err == nil {
		t.Fatal("accepted")
	}
	for _, want := range []string{
		"posture.interval", "posture.domain_timeout", "posture.resolver", "posture.outbound_ips",
		"host \"bad host\"", "port 0", "starttls \"pop3\"", "allow_private_cidrs", "dnsbl_zones",
		"posture.reports.addresses: \"name <a@b.test>\"", "builtin: reports",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Errorf("error lacks %q:\n%v", want, err)
		}
	}
}
