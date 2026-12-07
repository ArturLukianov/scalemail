package posture

import (
	"strings"
	"testing"

	"scalemail/internal/config"
)

// TestGatewayEntries keeps the shipped configurations in line with the
// design: the lab opens its own network and nothing else, DNSBL queries
// (third parties) are off, and the reports plugin runs after auth.
func TestGatewayEntries(t *testing.T) {
	for _, path := range []string{"../../lab/gateway.yaml", "../../deploy/gateway/config.example.yaml"} {
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		if len(cfg.Posture.DNSBLZones) != 0 {
			t.Errorf("%s: DNSBL zones must stay empty", path)
		}
		auth, rep := -1, -1
		for i, p := range cfg.Plugins {
			switch p.Builtin {
			case "auth":
				auth = i
			case "reports":
				rep = i
				if p.Phase != "network" || p.When != `direction == "inbound"` || p.AllowBlocking || p.MaxScore != 0 {
					t.Errorf("%s: reports entry %+v", path, p)
				}
			}
		}
		if rep < 0 || rep < auth {
			t.Errorf("%s: reports plugin missing or before auth", path)
		}
	}
	lab, _ := config.Load("../../lab/gateway.yaml")
	p := lab.Posture
	if strings.Join(p.AllowPrivateCIDRs, ",") != "10.77.0.0/24" || p.Resolver != "10.77.0.53:53" || p.ExtraCAFile != "/certs/ca.pem" ||
		strings.Join(p.OutboundIPs, ",") != "10.77.0.10" || len(p.Reports.Addresses) != 2 || !p.IsEnabled(lab.Policy.LocalDomains) {
		t.Errorf("lab posture %+v", p)
	}
	ex, _ := config.Load("../../deploy/gateway/config.example.yaml")
	if len(ex.Posture.AllowPrivateCIDRs) != 0 || len(ex.Posture.Reports.Addresses) != 0 {
		t.Errorf("example posture %+v", ex.Posture)
	}
}
