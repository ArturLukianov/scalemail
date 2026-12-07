package pluginrpc

import (
	"context"
	"net"
	"reflect"
	"testing"
	"time"

	pb "scalemail/gen/scalemail/plugin/v1"
	"scalemail/internal/core"
)

func TestEnumsMatch(t *testing.T) {
	pairs := []struct {
		name     string
		core, pb int
	}{
		{"inbound", int(core.Inbound), int(pb.Direction_DIRECTION_INBOUND)},
		{"outbound", int(core.Outbound), int(pb.Direction_DIRECTION_OUTBOUND)},
		{"info", int(core.SeverityInfo), int(pb.Severity_SEVERITY_INFO)},
		{"notice", int(core.SeverityNotice), int(pb.Severity_SEVERITY_NOTICE)},
		{"warning", int(core.SeverityWarning), int(pb.Severity_SEVERITY_WARNING)},
		{"error", int(core.SeverityError), int(pb.Severity_SEVERITY_ERROR)},
		{"critical", int(core.SeverityCritical), int(pb.Severity_SEVERITY_CRITICAL)},
		{"quarantine", int(core.ActionQuarantine), int(pb.Action_ACTION_QUARANTINE)},
		{"reject", int(core.ActionReject), int(pb.Action_ACTION_REJECT)},
		{"url", int(core.ArtifactURL), int(pb.ArtifactType_ARTIFACT_TYPE_URL)},
		{"domain", int(core.ArtifactDomain), int(pb.ArtifactType_ARTIFACT_TYPE_DOMAIN)},
		{"ip", int(core.ArtifactIP), int(pb.ArtifactType_ARTIFACT_TYPE_IP)},
		{"email", int(core.ArtifactEmail), int(pb.ArtifactType_ARTIFACT_TYPE_EMAIL)},
		{"hash", int(core.ArtifactHash), int(pb.ArtifactType_ARTIFACT_TYPE_HASH)},
		{"attachment", int(core.ArtifactAttachment), int(pb.ArtifactType_ARTIFACT_TYPE_ATTACHMENT)},
		{"qr", int(core.ArtifactQR), int(pb.ArtifactType_ARTIFACT_TYPE_QR)},
		{"text", int(core.ArtifactText), int(pb.ArtifactType_ARTIFACT_TYPE_TEXT)},
	}
	for _, p := range pairs {
		if p.core != p.pb {
			t.Errorf("%s: core has %d, proto has %d", p.name, p.core, p.pb)
		}
	}
}

// echo answers with a delta built from what it received, so the test sees
// both directions of the conversion.
type echo struct{ got *core.Message }

func (e *echo) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:    "echo",
		Version: "1",
		Rules:   []core.RuleInfo{{ID: "ECHO-1", Description: "d", DefaultSeverity: core.SeverityWarning}},
	}
}

func (e *echo) Process(_ context.Context, m *core.Message) (core.Delta, error) {
	e.got = m
	return core.Delta{
		Artifacts:   []core.Artifact{{Type: core.ArtifactURL, Value: "http://x.test/", Location: "body.html", Attrs: map[string]string{"k": "v"}}},
		Annotations: map[string]string{"seen": m.Envelope.MailFrom},
		Findings: []core.Finding{{
			RuleID: "ECHO-1", Severity: core.SeverityCritical, Score: 7, Title: "t",
			Evidence: "e", ArtifactIDs: []string{"a1"}, Action: core.ActionReject,
		}},
		Metrics: map[string]float64{"cost_usd": 0.25},
	}, nil
}

func TestRoundTrip(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	plugin := &echo{}
	done := make(chan error, 1)
	go func() { done <- Serve(ctx, l, plugin) }()

	c, err := Dial(ctx, l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	if !reflect.DeepEqual(c.Info(), plugin.Info()) {
		t.Errorf("info: got %+v", c.Info())
	}

	sent := &core.Message{
		ID:        "m1",
		Direction: core.Inbound,
		Envelope: core.Envelope{
			ClientIP: "10.0.0.1", ClientHostname: "h.test", Helo: "h", MailFrom: "a@x.test",
			RcptTo: []string{"b@y.test"}, TLS: true, TLSVersion: "TLSv1.3", TLSCipher: "c", AuthUser: "u",
		},
		Raw:         []byte("Subject: hi\r\n\r\nbody\r\n"),
		Artifacts:   []core.Artifact{{ID: "a1", Type: core.ArtifactDomain, Value: "X.test", Normalized: "x.test", Source: "p"}},
		Annotations: map[string]string{"k": "v"},
		Findings:    []core.Finding{{RuleID: "R-1", Severity: core.SeverityNotice, Plugin: "p"}},
		Score:       2,
		Org: &core.OrgContext{
			Name: "Corp", Domains: []string{"corp.test"}, Notes: "n", Revision: "r1",
			People:         []core.OrgPerson{{Name: "Alice Lab", Address: "alice@corp.test", Role: "CEO"}},
			Partners:       []core.OrgPartner{{Name: "Partner", Domains: []string{"partner.test"}}},
			Services:       []core.OrgService{{Name: "Login", Domains: []string{"login.corp.test"}, Note: "SSO"}},
			Procedures:     []core.OrgProcedure{{Topic: "Password reset", Text: "Only at login.corp.test."}},
			TrustedDomains: []string{"payroll.test"},
		},
	}
	delta, err := c.Process(ctx, sent)
	if err != nil {
		t.Fatal(err)
	}

	got := plugin.got
	if got.ID != sent.ID || got.Direction != sent.Direction || got.Score != sent.Score ||
		string(got.Raw) != string(sent.Raw) ||
		!reflect.DeepEqual(got.Envelope, sent.Envelope) ||
		!reflect.DeepEqual(got.Artifacts, sent.Artifacts) ||
		!reflect.DeepEqual(got.Annotations, sent.Annotations) ||
		!reflect.DeepEqual(got.Findings, sent.Findings) ||
		!reflect.DeepEqual(got.Org, sent.Org) {
		t.Errorf("message changed on the way to the plugin:\n got %+v\nsent %+v", got, sent)
	}
	if got.Header().Get("Subject") != "hi" {
		t.Errorf("header: got %q", got.Header().Get("Subject"))
	}

	want, _ := plugin.Process(ctx, sent)
	if !reflect.DeepEqual(delta, want) {
		t.Errorf("delta changed on the way back:\n got %+v\nwant %+v", delta, want)
	}

	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve: %v", err)
	}
}

// A plugin that went away must cost one failed call, not a timeout per
// message, and must be used again once it is back.
func TestUnreachablePluginFailsFastAndRecovers(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := l.Addr().String()
	srv := NewServer(&echo{})
	go srv.Serve(l)

	ctx := context.Background()
	c, err := Dial(ctx, addr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	msg := &core.Message{ID: "m", Raw: []byte("Subject: x\r\n\r\n")}
	if _, err := c.Process(ctx, msg); err != nil {
		t.Fatal(err)
	}

	srv.Stop()
	call := func() (time.Duration, error) {
		cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		start := time.Now()
		_, err := c.Process(cctx, msg)
		return time.Since(start), err
	}
	if _, err := call(); err == nil {
		t.Fatal("call to a stopped plugin succeeded")
	}
	for i := 0; i < 3; i++ {
		d, err := call()
		if err == nil {
			t.Fatal("call to a stopped plugin succeeded")
		}
		if d > 200*time.Millisecond {
			t.Fatalf("call %d to a plugin known to be down took %v", i, d)
		}
	}

	l2, err := net.Listen("tcp", addr)
	if err != nil {
		t.Skipf("cannot listen on %s again: %v", addr, err)
	}
	srv2 := NewServer(&echo{})
	go srv2.Serve(l2)
	defer srv2.Stop()
	deadline := time.Now().Add(15 * time.Second)
	for {
		if _, err := call(); err == nil {
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("plugin is back but calls still fail")
		}
		time.Sleep(200 * time.Millisecond)
	}
}
