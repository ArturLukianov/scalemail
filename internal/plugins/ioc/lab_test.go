package ioc

import (
	"context"
	"path/filepath"
	"testing"

	"scalemail/internal/config"
	"scalemail/internal/core"
)

// TestLabConfig keeps lab/gateway.yaml, lab/feeds and the smoke check in
// step: the ioc entry must decode, and the link the smoke test sends must be
// flagged by the lab list. Nothing is downloaded: New does not start the
// refresh, and the abuse.ch feeds stay disabled without a key.
func TestLabConfig(t *testing.T) {
	t.Setenv("ABUSECH_AUTH_KEY", "")
	t.Setenv("URLHAUS_AUTH_KEY", "")
	t.Setenv("THREATFOX_AUTH_KEY", "")
	cfg, err := config.Load("../../../lab/gateway.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var entry *config.Plugin
	for i := range cfg.Plugins {
		if cfg.Plugins[i].Builtin == "ioc" {
			entry = &cfg.Plugins[i]
		}
	}
	if entry == nil || !entry.IsEnabled() || entry.Phase != "network" {
		t.Fatalf("ioc entry missing, disabled or in the wrong phase: %+v", entry)
	}
	s := DefaultSettings()
	if err := entry.DecodeSettings(&s); err != nil {
		t.Fatal(err)
	}
	s.CacheDir = t.TempDir()
	found := false
	for i, f := range s.Feeds {
		if f.Name == "lab-evil" {
			found = true
			// Same file as mounted at /etc/scalemail/feeds in the container.
			s.Feeds[i].Path = filepath.Join("../../../lab/feeds", filepath.Base(f.Path))
		}
	}
	if !found {
		t.Fatal("feed lab-evil not configured")
	}
	p, err := New(s)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()

	m := &core.Message{Artifacts: []core.Artifact{
		{ID: "a1", Type: core.ArtifactURL, Value: "http://login.evil.test/account/verify", Location: "body.plain"},
		{ID: "a2", Type: core.ArtifactDomain, Value: "login.evil.test", Location: "url:a1"},
		{ID: "a3", Type: core.ArtifactURL, Value: "http://cdn.malware.evil.test/x.exe", Location: "body.plain"},
		{ID: "a4", Type: core.ArtifactEmail, Value: "mallory@evil.test", Location: "header.From"},
	}}
	d, err := p.Process(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]bool{}
	for _, f := range d.Findings {
		got[f.RuleID] = true
	}
	if len(d.Findings) != 2 || !got[RuleURL] || !got[RuleDomain] {
		t.Errorf("findings = %+v; want the listed URL and the listed domain, and nothing for the sender's own domain", d.Findings)
	}
}
