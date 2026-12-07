// Package dkimsign is the built-in plugin "dkim-sign": it signs outbound
// mail with our domain's DKIM key and asks the milter to add the
// DKIM-Signature header. Configure it in phase "expensive" as the last
// plugin, so that nothing runs after the signature is made.
package dkimsign

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"os"
	"strings"

	"github.com/emersion/go-msgauth/dkim"

	"scalemail/internal/core"
	"scalemail/internal/mailaddr"
	"scalemail/internal/plugins"
)

// Settings is the "settings" block of the plugin's configuration entry.
type Settings struct {
	// KeyFile is a PEM private key (RSA in PKCS#1 or PKCS#8, or Ed25519 in
	// PKCS#8). It must not be accessible to group or others.
	KeyFile  string `yaml:"key_file"`
	Domain   string `yaml:"domain"`
	Selector string `yaml:"selector"`
	// Headers to sign when present. Default: DefaultHeaders.
	Headers []string `yaml:"headers"`
}

// DefaultHeaders follows RFC 6376 section 5.4.1. Only those present in the
// message are signed, so that Postfix adding a missing Date or Message-ID
// later does not break the signature.
var DefaultHeaders = []string{
	"From", "Sender", "Reply-To", "Subject", "Date", "Message-ID", "To", "Cc",
	"MIME-Version", "Content-Type", "Content-Transfer-Encoding",
	"In-Reply-To", "References", "List-Unsubscribe", "List-Unsubscribe-Post",
}

func init() {
	plugins.Register("dkim-sign", func(decode func(any) error) (core.Plugin, error) {
		var s Settings
		if err := decode(&s); err != nil {
			return nil, fmt.Errorf("dkim-sign: settings: %w", err)
		}
		return New(s)
	})
}

// Plugin holds the key and is safe for concurrent use.
type Plugin struct {
	domain   string
	selector string
	headers  []string
	signer   crypto.Signer
}

// New loads the key. It refuses a key file that is missing, unparsable or
// readable by others: a leaked key lets anybody send as our domain.
func New(s Settings) (*Plugin, error) {
	if s.KeyFile == "" || s.Domain == "" || s.Selector == "" {
		return nil, errors.New("dkim-sign: key_file, domain and selector are required")
	}
	signer, err := LoadKey(s.KeyFile)
	if err != nil {
		return nil, fmt.Errorf("dkim-sign: %w", err)
	}
	headers := s.Headers
	if len(headers) == 0 {
		headers = DefaultHeaders
	}
	hasFrom := false
	for _, h := range headers {
		if strings.EqualFold(h, "From") {
			hasFrom = true
		}
	}
	if !hasFrom {
		return nil, errors.New("dkim-sign: headers must include From")
	}
	return &Plugin{
		domain:   strings.ToLower(strings.TrimSuffix(s.Domain, ".")),
		selector: s.Selector,
		headers:  headers,
		signer:   signer,
	}, nil
}

// LoadKey reads a private key file after checking its permissions.
func LoadKey(path string) (crypto.Signer, error) {
	fi, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	if fi.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("key file %s has mode %v: it must not be accessible to group or others (chmod 400)", path, fi.Mode().Perm())
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	return ParseKey(data)
}

// ParseKey decodes a PEM private key usable for DKIM.
func ParseKey(data []byte) (crypto.Signer, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, errors.New("key file holds no PEM block")
	}
	var key any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "PRIVATE KEY":
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	default:
		return nil, fmt.Errorf("key file holds a %q block, want a private key", block.Type)
	}
	if err != nil {
		return nil, fmt.Errorf("key file: %w", err)
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		if k.N.BitLen() < 1024 {
			return nil, fmt.Errorf("RSA key of %d bits is too short for DKIM", k.N.BitLen())
		}
		return k, nil
	case ed25519.PrivateKey:
		return k, nil
	}
	return nil, fmt.Errorf("key type %T cannot sign DKIM", key)
}

func (p *Plugin) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        "dkim-sign",
		Version:     "1.0.0",
		Description: "DKIM signature for outbound mail of " + p.domain,
	}
}

// Process signs outbound mail whose From is in our domain or a subdomain of
// it. Other From domains would not align with our signature, and signing
// them would only lend our name to whatever a user put in the header.
func (p *Plugin) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	if m.Direction != core.Outbound || !p.ownsFrom(m.Header()) {
		return core.Delta{}, nil
	}
	raw := withCRLF(m.Raw)
	keys := p.presentHeaders(raw)
	// Over-signing From: a From added after signing breaks the signature.
	keys = append(keys, "From")

	signer, err := dkim.NewSigner(&dkim.SignOptions{
		Domain:   p.domain,
		Selector: p.selector,
		Signer:   p.signer,
		Hash:     crypto.SHA256,
		// Relaxed survives the re-folding a milter or relay may apply.
		HeaderCanonicalization: dkim.CanonicalizationRelaxed,
		BodyCanonicalization:   dkim.CanonicalizationRelaxed,
		HeaderKeys:             keys,
	})
	if err != nil {
		return core.Delta{}, fmt.Errorf("dkim-sign: %w", err)
	}
	if _, err := io.Copy(signer, &ctxReader{ctx: ctx, r: bytes.NewReader(raw)}); err != nil {
		signer.Close()
		return core.Delta{}, fmt.Errorf("dkim-sign: %w", err)
	}
	if err := signer.Close(); err != nil {
		return core.Delta{}, fmt.Errorf("dkim-sign: %w", err)
	}
	return core.Delta{Annotations: map[string]string{"header:DKIM-Signature": headerValue(signer.Signature())}}, nil
}

// headerValue turns "DKIM-Signature: v=1; ...\r\n  b=...\r\n" into the value
// on one line. The milter adds the header by name; with relaxed header
// canonicalization the folding does not matter to verifiers.
func headerValue(field string) string {
	_, v, _ := strings.Cut(field, ":")
	v = strings.ReplaceAll(v, "\r\n", "")
	return strings.TrimSpace(v)
}

func (p *Plugin) ownsFrom(h mail.Header) bool {
	froms := h["From"]
	if len(froms) != 1 {
		return false
	}
	addrs, err := mailaddr.ParseList(froms[0])
	if err != nil || len(addrs) != 1 {
		return false
	}
	at := strings.LastIndexByte(addrs[0].Address, '@')
	if at < 0 {
		return false
	}
	d := strings.ToLower(strings.TrimSuffix(addrs[0].Address[at+1:], "."))
	return d == p.domain || strings.HasSuffix(d, "."+p.domain)
}

// presentHeaders returns the configured header names that occur in the
// message, each as often as it occurs.
func (p *Plugin) presentHeaders(raw []byte) []string {
	counts := map[string]int{}
	end := bytes.Index(raw, []byte("\r\n\r\n"))
	if end < 0 {
		end = len(raw)
	}
	for _, line := range strings.Split(string(raw[:end]), "\r\n") {
		if line == "" || line[0] == ' ' || line[0] == '\t' {
			continue
		}
		name, _, ok := strings.Cut(line, ":")
		if ok {
			counts[strings.ToLower(strings.TrimSpace(name))]++
		}
	}
	var out []string
	for _, h := range p.headers {
		for range counts[strings.ToLower(h)] {
			out = append(out, h)
		}
	}
	return out
}

// withCRLF returns raw with every bare LF turned into CRLF, copying only
// when needed. The signature is computed over CRLF lines, as on the wire.
func withCRLF(raw []byte) []byte {
	if !bytes.Contains(raw, []byte("\n")) || bytes.Count(raw, []byte("\n")) == bytes.Count(raw, []byte("\r\n")) {
		return raw
	}
	var b bytes.Buffer
	b.Grow(len(raw) + len(raw)/40)
	for i, c := range raw {
		if c == '\n' && (i == 0 || raw[i-1] != '\r') {
			b.WriteByte('\r')
		}
		b.WriteByte(c)
	}
	return b.Bytes()
}

// ctxReader stops a long copy when the plugin's timeout expires.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (c *ctxReader) Read(b []byte) (int, error) {
	if err := c.ctx.Err(); err != nil {
		return 0, err
	}
	return c.r.Read(b)
}
