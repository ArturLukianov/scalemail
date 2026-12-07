package main

import (
	"context"
	"io"
	"log/slog"
	"net/http/httptest"
	"testing"
	"time"

	"scalemail/internal/core"
	"scalemail/internal/plugins/domainage"
)

// TestWithPlugin runs the domain-age plugin against this server, the way
// lab/gateway.yaml configures it.
func TestWithPlugin(t *testing.T) {
	now := time.Now()
	srv := httptest.NewServer(handler(func() time.Time { return now }, slog.New(slog.NewTextHandler(io.Discard, nil))))
	defer srv.Close()
	s := domainage.DefaultSettings()
	s.CacheFile, s.BootstrapFile, s.BootstrapURL = "", "", ""
	s.Servers = map[string]string{"test": srv.URL}
	p, err := domainage.New(s, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer p.Close()
	m := &core.Message{Artifacts: []core.Artifact{
		{ID: "a1", Type: core.ArtifactDomain, Value: "evil.test", Location: "header.From"},
		{ID: "a2", Type: core.ArtifactDomain, Value: "www.c0rp.test", Location: "body.plain"},
		{ID: "a3", Type: core.ArtifactDomain, Value: "www.partner.test", Location: "body.plain"},
		{ID: "a4", Type: core.ArtifactDomain, Value: "unknown.test", Location: "body.plain"},
	}}
	d, err := p.Process(context.Background(), m)
	if err != nil {
		t.Fatal(err)
	}
	rules := map[string]int{}
	for _, f := range d.Findings {
		rules[f.RuleID] = f.Score
	}
	if rules[domainage.RuleSender] != 5 || rules[domainage.RuleLink] != 5 || len(rules) != 2 {
		t.Fatalf("findings %+v", d.Findings)
	}
	if d.Annotations["domain.newest"] != "evil.test" || d.Annotations["domain.age.min_days"] != "3" {
		t.Errorf("annotations %v", d.Annotations)
	}
}
