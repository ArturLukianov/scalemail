package config

import (
	"strings"
	"testing"
	"time"
)

func TestPolicyModeAndTraps(t *testing.T) {
	cfg, err := Parse([]byte("policy:\n  thresholds: {tag: 5, quarantine: 10, reject: 20}\n"))
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Policy.Mode != ModeEnforce || cfg.Policy.Monitor() {
		t.Errorf("default mode %q", cfg.Policy.Mode)
	}
	cfg, err = Parse([]byte(`
policy:
  mode: monitor
  trap_recipients: ["@scalemail.test", "!dmarc@scalemail.test", "trap@other.test"]
archive:
  dir: /var/lib/scalemail/archive
  max_bytes_total: 1000000
  max_age: 2160h
`))
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.Policy.Monitor() || len(cfg.Policy.TrapRecipients) != 3 || cfg.Archive.MaxAge != 90*24*time.Hour {
		t.Errorf("read wrongly: %+v %+v", cfg.Policy, cfg.Archive)
	}
	for _, bad := range []string{
		"policy:\n  mode: audit\n",
		"policy:\n  trap_recipients: [nobody]\n",
		"policy:\n  trap_recipients: [\"a@b@c.test\"]\n",
		"policy:\n  trap_recipients: [\"@localhost\"]\n",
		"archive:\n  dir: /x\n  max_age: -1h\n",
	} {
		if _, err := Parse([]byte(bad)); err == nil {
			t.Errorf("accepted %q", strings.TrimSpace(bad))
		}
	}
}
