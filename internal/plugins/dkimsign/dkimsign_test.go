package dkimsign

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/emersion/go-msgauth/dkim"

	"scalemail/internal/core"
)

var rsaKey = func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
}()

func writeKey(t *testing.T, block *pem.Block, mode os.FileMode) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "corp.test.lab.key")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), mode); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(path, mode); err != nil { // umask may have cut the mode
		t.Fatal(err)
	}
	return path
}

func pkcs8(t *testing.T, k crypto.Signer) *pem.Block {
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return &pem.Block{Type: "PRIVATE KEY", Bytes: der}
}

// dnsRecord is the TXT record lab-init publishes for a key.
func dnsRecord(t *testing.T, k crypto.Signer) string {
	switch pub := k.Public().(type) {
	case *rsa.PublicKey:
		der, err := x509.MarshalPKIXPublicKey(pub)
		if err != nil {
			t.Fatal(err)
		}
		return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der)
	case ed25519.PublicKey:
		return "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(pub)
	}
	t.Fatalf("key type %T", k)
	return ""
}

const message = "From: Alice Lab <alice@corp.test>\r\nTo: bob@partner.test\r\nSubject: report\r\n" +
	"Date: Sun, 06 Dec 2026 10:00:00 +0000\r\nMessage-ID: <42@corp.test>\r\n\r\nHi Bob,\r\nthe report.\r\n"

func outbound(raw string) *core.Message {
	return &core.Message{Direction: core.Outbound, Raw: []byte(raw), Envelope: core.Envelope{AuthUser: "alice@corp.test"}}
}

// verify adds the header from the delta as the milter would and checks it
// against the key's DNS record.
func verify(t *testing.T, k crypto.Signer, d core.Delta, delivered string) error {
	t.Helper()
	v, ok := d.Annotations["header:DKIM-Signature"]
	if !ok {
		t.Fatalf("no signature in %+v", d)
	}
	if strings.ContainsAny(v, "\r\n") {
		t.Errorf("header value has a line break: %q", v)
	}
	full := "Received: from x by mail.corp.test\r\nDKIM-Signature: " + v + "\r\n" + delivered
	verifs, err := dkim.VerifyWithOptions(strings.NewReader(full), &dkim.VerifyOptions{
		LookupTXT: func(name string) ([]string, error) {
			if name != "lab._domainkey.corp.test" {
				t.Errorf("lookup of %s", name)
			}
			return []string{dnsRecord(t, k)}, nil
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(verifs) != 1 || verifs[0].Domain != "corp.test" {
		t.Fatalf("verifications %+v", verifs)
	}
	return verifs[0].Err
}

func newPlugin(t *testing.T, k crypto.Signer, block *pem.Block) *Plugin {
	t.Helper()
	if block == nil {
		block = pkcs8(t, k)
	}
	p, err := New(Settings{KeyFile: writeKey(t, block, 0o400), Domain: "corp.test", Selector: "lab"})
	if err != nil {
		t.Fatal(err)
	}
	return p
}

func TestSignAndVerify(t *testing.T) {
	_, edKey, _ := ed25519.GenerateKey(rand.Reader)
	tests := []struct {
		name  string
		key   crypto.Signer
		block func(t *testing.T) *pem.Block
		raw   string
	}{
		{"RSA PKCS#8 (openssl genrsa)", rsaKey, nil, message},
		{"RSA PKCS#1", rsaKey, func(*testing.T) *pem.Block {
			return &pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(rsaKey)}
		}, message},
		{"Ed25519", edKey, nil, message},
		{"stored with LF line ends", rsaKey, nil, strings.ReplaceAll(message, "\r\n", "\n")},
		{"From in a subdomain", rsaKey, nil, strings.Replace(message, "alice@corp.test", "alice@lists.corp.test", 1)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var block *pem.Block
			if tt.block != nil {
				block = tt.block(t)
			}
			p := newPlugin(t, tt.key, block)
			d, err := p.Process(context.Background(), outbound(tt.raw))
			if err != nil {
				t.Fatal(err)
			}
			delivered := strings.ReplaceAll(strings.ReplaceAll(tt.raw, "\r\n", "\n"), "\n", "\r\n")
			if err := verify(t, tt.key, d, delivered); err != nil {
				t.Errorf("signature does not verify: %v", err)
			}
		})
	}
}

func TestSignatureCoversWhatMatters(t *testing.T) {
	p := newPlugin(t, rsaKey, nil)
	d, err := p.Process(context.Background(), outbound(message))
	if err != nil {
		t.Fatal(err)
	}
	v := d.Annotations["header:DKIM-Signature"]
	for _, want := range []string{"d=corp.test", "s=lab", "c=relaxed/relaxed", "a=rsa-sha256"} {
		if !strings.Contains(v, want) {
			t.Errorf("signature %q lacks %s", v, want)
		}
	}
	changes := map[string]string{
		"subject changed": strings.Replace(message, "Subject: report", "Subject: urgent", 1),
		"body changed":    strings.Replace(message, "the report", "the invoice", 1),
		"second From":     "From: ceo@corp.test\r\n" + message,
	}
	for name, delivered := range changes {
		t.Run(name, func(t *testing.T) {
			if err := verify(t, rsaKey, d, delivered); err == nil {
				t.Error("signature still verifies")
			}
		})
	}
	t.Run("missing Date added later", func(t *testing.T) {
		noDate := strings.Replace(message, "Date: Sun, 06 Dec 2026 10:00:00 +0000\r\n", "", 1)
		d, err := p.Process(context.Background(), outbound(noDate))
		if err != nil {
			t.Fatal(err)
		}
		if err := verify(t, rsaKey, d, "Date: Mon, 07 Dec 2026 10:00:00 +0000\r\n"+noDate); err != nil {
			t.Errorf("Postfix adding Date broke the signature: %v", err)
		}
	})
}

func TestNotSigned(t *testing.T) {
	p := newPlugin(t, rsaKey, nil)
	tests := map[string]*core.Message{
		"inbound":            {Direction: core.Inbound, Raw: []byte(message)},
		"foreign From":       outbound(strings.Replace(message, "alice@corp.test", "alice@partner.test", 1)),
		"look-alike domain":  outbound(strings.Replace(message, "alice@corp.test", "alice@evilcorp.test", 1)),
		"two From addresses": outbound(strings.Replace(message, "<alice@corp.test>", "<alice@corp.test>, bob@corp.test", 1)),
		"no From":            outbound(strings.Replace(message, "From: Alice Lab <alice@corp.test>\r\n", "", 1)),
		"unparsable message": outbound("garbage"),
	}
	for name, m := range tests {
		t.Run(name, func(t *testing.T) {
			d, err := p.Process(context.Background(), m)
			if err != nil || len(d.Annotations) != 0 {
				t.Errorf("got %+v, %v; want nothing", d, err)
			}
		})
	}
}

func TestNewRefuses(t *testing.T) {
	good := writeKey(t, pkcs8(t, rsaKey), 0o400)
	tests := map[string]Settings{
		"missing key file":   {KeyFile: filepath.Join(t.TempDir(), "nope.key"), Domain: "corp.test", Selector: "lab"},
		"world-readable key": {KeyFile: writeKey(t, pkcs8(t, rsaKey), 0o644), Domain: "corp.test", Selector: "lab"},
		"group-readable key": {KeyFile: writeKey(t, pkcs8(t, rsaKey), 0o440), Domain: "corp.test", Selector: "lab"},
		"not PEM":            {KeyFile: writeKey(t, &pem.Block{Type: "CERTIFICATE", Bytes: []byte{1}}, 0o400), Domain: "corp.test", Selector: "lab"},
		"no domain":          {KeyFile: good, Selector: "lab"},
		"no selector":        {KeyFile: good, Domain: "corp.test"},
		"headers lack From":  {KeyFile: good, Domain: "corp.test", Selector: "lab", Headers: []string{"Subject"}},
	}
	for name, s := range tests {
		t.Run(name, func(t *testing.T) {
			if _, err := New(s); err == nil {
				t.Error("accepted")
			}
		})
	}
	if _, err := New(Settings{KeyFile: good, Domain: "corp.test", Selector: "lab"}); err != nil {
		t.Errorf("good settings refused: %v", err)
	}
}

func TestCancelledContext(t *testing.T) {
	p := newPlugin(t, rsaKey, nil)
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	big := message + strings.Repeat("x", 1<<20)
	if _, err := p.Process(ctx, outbound(big)); err == nil {
		t.Error("signed despite a cancelled context")
	}
}
