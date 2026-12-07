package pagecheck

import (
	"context"
	"net"
	"reflect"
	"testing"
	"time"

	"scalemail/internal/pluginrpc"
)

// TestGRPCRoundTrip serves the plugin as cmd/plugin-pagecheck does and
// calls it through the gateway's client; the company context must arrive,
// or the listed-service name would not raise the credential finding to 7.
func TestGRPCRoundTrip(t *testing.T) {
	srv := newLabServer(t)
	p := newLabPlugin(t, srv, nil)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- pluginrpc.Serve(ctx, l, p) }()
	c, err := pluginrpc.Dial(ctx, l.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if !reflect.DeepEqual(c.Info(), p.Info()) {
		t.Errorf("info: %+v", c.Info())
	}
	d, err := c.Process(ctx, labMsg(srv, "login.evil.test/login/"))
	if err != nil {
		t.Fatal(err)
	}
	if f := findingsOf(d)[RuleCredentialForm]; f.Score != 7 {
		t.Errorf("findings over gRPC: %+v", d.Findings)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("serve: %v", err)
	}
}
