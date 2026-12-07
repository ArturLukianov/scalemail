package pagecheck

import (
	"os"
	"strings"
	"testing"

	"scalemail/internal/config"
)

// TestGatewayEntries keeps the gateway entries in step with the plugin's
// own configuration: off by default, run for inbound mail whatever its
// score (the design: fetching is not limited to mail already suspicious),
// a timeout above the plugin's budget, and a cap below quarantine.
func TestGatewayEntries(t *testing.T) {
	pairs := map[string]string{
		"../../../lab/gateway.yaml":                   "../../../lab/plugin-pagecheck.yaml",
		"../../../deploy/gateway/config.example.yaml": "../../../deploy/plugin-pagecheck/config.example.yaml",
	}
	for gw, pc := range pairs {
		cfg, err := config.Load(gw)
		if err != nil {
			t.Fatal(err)
		}
		var e *config.Plugin
		for i := range cfg.Plugins {
			if cfg.Plugins[i].Name == "pagecheck" {
				e = &cfg.Plugins[i]
			}
		}
		if e == nil || e.Type != "grpc" || e.Phase != "expensive" || e.IsEnabled() || e.OnError != config.OnErrorIgnore {
			t.Fatalf("%s: pagecheck entry missing or wrong: %+v", gw, e)
		}
		if e.When != `direction == "inbound" && score < 20` {
			t.Errorf("%s: when %q", gw, e.When)
		}
		if e.MaxScore == 0 || e.MaxScore >= cfg.Policy.Thresholds.Quarantine {
			t.Errorf("%s: max_score %d", gw, e.MaxScore)
		}
		pcfg, err := LoadConfig(pc)
		if err != nil {
			t.Fatal(err)
		}
		if pcfg.Budget+2e9 > e.Timeout {
			t.Errorf("%s: timeout %v leaves too little room over the budget %v", gw, e.Timeout, pcfg.Budget)
		}
	}
	// The lab opens its own network and nothing else.
	lab, _ := LoadConfig("../../../lab/plugin-pagecheck.yaml")
	if strings.Join(lab.AllowPrivateCIDRs, ",") != "10.77.0.0/24" {
		t.Errorf("lab allow_private_cidrs %v", lab.AllowPrivateCIDRs)
	}
	// The scenario switches the entry on by this exact comment.
	data, _ := os.ReadFile("../../../lab/gateway.yaml")
	if !strings.Contains(string(data), "enabled: false # lab/scenarios/18-pagecheck.sh switches it on") {
		t.Error("lab/gateway.yaml lost the marker lab/scenarios/18-pagecheck.sh edits")
	}
}
