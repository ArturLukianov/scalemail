package domainage

import (
	"path/filepath"
	"testing"

	"scalemail/internal/config"
)

// TestShippedConfigs keeps lab/gateway.yaml and the example configuration
// in step with the settings: both entries decode and build, the lab points
// .test at the stand-in RDAP server, and the timeouts leave room.
func TestShippedConfigs(t *testing.T) {
	for _, path := range []string{"../../../lab/gateway.yaml", "../../../deploy/gateway/config.example.yaml"} {
		cfg, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		var entry *config.Plugin
		for i := range cfg.Plugins {
			if cfg.Plugins[i].Builtin == "domain-age" {
				entry = &cfg.Plugins[i]
			}
		}
		if entry == nil || entry.Phase != "network" || entry.OnError != config.OnErrorIgnore {
			t.Fatalf("%s: domain-age entry missing or wrong: %+v", path, entry)
		}
		s := DefaultSettings()
		if err := entry.DecodeSettings(&s); err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		if s.Budget >= entry.Timeout {
			t.Errorf("%s: budget %v must be below the plugin timeout %v", path, s.Budget, entry.Timeout)
		}
		if entry.MaxScore == 0 || entry.MaxScore >= cfg.Policy.Thresholds.Quarantine {
			t.Errorf("%s: max_score %d should keep the plugin below quarantine", path, entry.MaxScore)
		}
		dir := t.TempDir()
		s.CacheFile, s.BootstrapFile, s.BootstrapURL = filepath.Join(dir, "c.json"), filepath.Join(dir, "b.json"), ""
		p, err := New(s, quiet())
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		p.Close()
		if path == "../../../lab/gateway.yaml" {
			if !entry.IsEnabled() || s.Servers["test"] != "http://10.77.0.40:8080/" {
				t.Errorf("lab entry disabled or not pointing at the lab RDAP server: %v", s.Servers)
			}
		}
	}
}
