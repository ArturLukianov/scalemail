package config

import (
	"os"
	"strings"
	"testing"
	"time"
)

func TestAuthNoneNeedsLoopback(t *testing.T) {
	for _, tc := range []struct {
		yaml string
		ok   bool
	}{
		{"", true}, // default listener 127.0.0.1:8080, mode none
		{"listen: {http: '[::1]:8080'}", true},
		{"listen: {http: 'localhost:8080'}", true},
		{"listen: {http: '0.0.0.0:8080'}", false},
		{"listen: {http: ':8080'}", false},
		{"listen: {http: '192.0.2.10:8080'}", false},
		{"listen: {http: '0.0.0.0:8080'}\nauth: {allow_insecure_no_auth: true}", true},
		{"listen: {http: '0.0.0.0:8080'}\nauth: {mode: local}", true},
	} {
		_, err := Parse([]byte(tc.yaml))
		if (err == nil) != tc.ok {
			t.Errorf("%q: %v", tc.yaml, err)
		}
		if err != nil && !strings.Contains(err.Error(), "user add") {
			t.Errorf("the error should say how to create an administrator: %v", err)
		}
	}
}

func TestAuthSettings(t *testing.T) {
	cfg, err := Parse([]byte("auth: {mode: local, cookie_secure: true, idle_timeout: 30m, trusted_proxies: [10.0.0.0/8, 192.0.2.1], audit_keep: 0}"))
	if err != nil {
		t.Fatal(err)
	}
	a := cfg.Auth
	if !a.CookieSecure || a.IdleTimeout != 30*time.Minute || a.MaxLifetime != 12*time.Hour || a.AuditKeepOrDefault() != 0 {
		t.Errorf("%+v", a)
	}
	if p := a.ProxyPrefixes(); len(p) != 2 || p[1].Bits() != 32 {
		t.Errorf("proxies: %v", p)
	}
	if def, _ := Parse(nil); def.Auth.Mode != AuthNone || def.Auth.AuditKeepOrDefault() != 100_000 {
		t.Errorf("defaults: %+v", def.Auth)
	}
	_, err = Parse([]byte("auth: {mode: ldap, idle_timeout: 13h, trusted_proxies: [proxy.example], audit_keep: -1}"))
	for _, want := range []string{`"ldap"`, "idle_timeout must not be longer", "proxy.example", "audit_keep"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("error does not mention %q: %v", want, err)
		}
	}
}

func TestExampleUsesLocalAuth(t *testing.T) {
	data, err := os.ReadFile("../../deploy/gateway/config.example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	cfg, err := Parse(data)
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Auth.Mode != AuthLocal || !cfg.Auth.CookieSecure {
		t.Errorf("the example should document mode local with secure cookies: %+v", cfg.Auth)
	}
}
