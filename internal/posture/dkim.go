package posture

import (
	"context"
	"crypto"
	"crypto/ed25519"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

// DKIM: for every key the dkim-sign plugin signs with, the published key
// exists, parses, is not revoked or in test mode, is long enough and is
// the public half of the gateway's private key. The private key never
// leaves this function's caller: only its public half is compared and
// printed (as the record to publish).

// DKIMKey is one signing key of the dkim-sign plugin.
type DKIMKey struct {
	Domain   string
	Selector string
	// Public is the public half of the signing key; nil when the key file
	// could not be read (LoadErr says why).
	Public  crypto.PublicKey
	LoadErr string
}

type dkimTags map[string]string

func parseTags(rec string) (dkimTags, error) {
	tags := dkimTags{}
	for _, part := range strings.Split(rec, ";") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		k, v, ok := strings.Cut(part, "=")
		if !ok {
			return nil, fmt.Errorf("tag %q has no value", clip(part, 32))
		}
		k = strings.TrimSpace(k)
		if _, dup := tags[k]; dup {
			return nil, fmt.Errorf("tag %q given twice", clip(k, 32))
		}
		tags[k] = strings.TrimSpace(v)
	}
	return tags, nil
}

// dkimRecordFor is the TXT value that publishes pub.
func dkimRecordFor(pub crypto.PublicKey) (string, error) {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		der, err := x509.MarshalPKIXPublicKey(k)
		if err != nil {
			return "", err
		}
		return "v=DKIM1; k=rsa; p=" + base64.StdEncoding.EncodeToString(der), nil
	case ed25519.PublicKey:
		return "v=DKIM1; k=ed25519; p=" + base64.StdEncoding.EncodeToString(k), nil
	}
	return "", errors.New("unsupported key type")
}

func samePublic(a, b crypto.PublicKey) bool {
	type eq interface{ Equal(crypto.PublicKey) bool }
	if x, ok := a.(eq); ok {
		return x.Equal(b)
	}
	return false
}

func (r *runner) checkDKIM(ctx context.Context, domain string) []Check {
	var keys []DKIMKey
	for _, k := range r.dkim {
		if k.Domain == domain {
			keys = append(keys, k)
		}
	}
	if len(keys) == 0 {
		return []Check{{Family: FamilyDKIM, Name: "signing", Target: domain, Status: StatusInfo, Code: "dkim.not_signing", Hint: "dkim.configure"}}
	}
	var out []Check
	for _, k := range keys {
		out = append(out, r.checkDKIMKey(ctx, k)...)
	}
	return out
}

func (r *runner) checkDKIMKey(ctx context.Context, k DKIMKey) []Check {
	name := k.Selector + "._domainkey." + k.Domain
	ck := func(n string, st Status, code string, params map[string]string) Check {
		return Check{Family: FamilyDKIM, Name: n, Target: name, Status: st, Code: code, Params: params}
	}
	var fix *Fix
	if k.Public != nil {
		if v, err := dkimRecordFor(k.Public); err == nil {
			fix = &Fix{Name: name, Type: "TXT", Value: v}
		}
	}
	resp, err := r.res.Query(ctx, name, TypeTXT)
	if err != nil {
		return []Check{ck("record", StatusUnknown, "dns.error", p("error", err.Error()))}
	}
	var recs []string
	for _, rr := range resp.Of(TypeTXT) {
		recs = append(recs, rr.Text)
	}
	if len(recs) == 0 {
		c := ck("record", StatusFail, "dkim.missing", p("selector", k.Selector))
		c.Hint, c.Fix = "dkim.publish", fix
		return []Check{c}
	}
	if len(recs) > 1 {
		c := ck("record", StatusFail, "dkim.multiple", p("count", strconv.Itoa(len(recs))))
		c.Hint, c.Fix, c.Records = "dkim.publish", fix, clipRecords(recs)
		return []Check{c}
	}
	raw := recs[0]
	rc := ck("record", StatusOK, "dkim.present", p("selector", k.Selector))
	rc.Records = clipRecords([]string{raw})
	out := []Check{rc}
	bad := func(c Check) []Check {
		c.Fix = fix
		if c.Hint == "" {
			c.Hint = "dkim.publish"
		}
		return append(out, c)
	}
	tags, err := parseTags(raw)
	if err != nil {
		return bad(ck("syntax", StatusFail, "dkim.syntax", p("error", err.Error())))
	}
	if v, ok := tags["v"]; ok && v != "DKIM1" {
		return bad(ck("syntax", StatusFail, "dkim.syntax", p("error", "v="+v)))
	}
	pb, ok := tags["p"]
	if !ok {
		return bad(ck("syntax", StatusFail, "dkim.syntax", p("error", "no p= tag")))
	}
	if strings.Join(strings.Fields(pb), "") == "" {
		return bad(ck("key", StatusFail, "dkim.revoked", nil))
	}
	der, err := base64.StdEncoding.DecodeString(strings.Join(strings.Fields(pb), ""))
	if err != nil {
		return bad(ck("syntax", StatusFail, "dkim.syntax", p("error", "p= is not base64")))
	}
	kt := tags["k"]
	if kt == "" {
		kt = "rsa"
	}
	var pub crypto.PublicKey
	keyCheck := ck("key", StatusOK, "dkim.key_ok", nil)
	switch kt {
	case "rsa":
		parsed, err := x509.ParsePKIXPublicKey(der)
		if err != nil {
			if pk, err2 := x509.ParsePKCS1PublicKey(der); err2 == nil {
				parsed = pk
			} else {
				return bad(ck("key", StatusFail, "dkim.key_unparsable", p("error", err.Error())))
			}
		}
		rk, ok := parsed.(*rsa.PublicKey)
		if !ok {
			return bad(ck("key", StatusFail, "dkim.key_unparsable", p("error", "k=rsa but the key is not RSA")))
		}
		pub = rk
		bits := rk.N.BitLen()
		keyCheck.Params = p("type", "rsa", "bits", strconv.Itoa(bits))
		switch {
		case bits < 1024:
			keyCheck.Status, keyCheck.Code, keyCheck.Hint = StatusFail, "dkim.key_weak", "dkim.rotate_2048"
		case bits < 2048:
			keyCheck.Status, keyCheck.Code, keyCheck.Hint = StatusWarn, "dkim.key_short", "dkim.rotate_2048"
		}
	case "ed25519":
		if len(der) != ed25519.PublicKeySize {
			return bad(ck("key", StatusFail, "dkim.key_unparsable", p("error", "ed25519 key is not 32 bytes")))
		}
		pub = ed25519.PublicKey(der)
		keyCheck.Params = p("type", "ed25519", "bits", "256")
	default:
		return bad(ck("key", StatusFail, "dkim.key_unparsable", p("error", "unknown key type k="+kt)))
	}
	out = append(out, keyCheck)
	if t := tags["t"]; t != "" {
		for _, f := range strings.Split(t, ":") {
			if strings.TrimSpace(f) == "y" {
				c := ck("testing", StatusWarn, "dkim.testing", nil)
				c.Hint = "dkim.remove_testing"
				out = append(out, c)
			}
		}
	}
	match := ck("match", StatusOK, "dkim.match", nil)
	switch {
	case k.Public == nil:
		match.Status, match.Code, match.Params = StatusUnknown, "dkim.key_unreadable", p("error", k.LoadErr)
	case !samePublic(k.Public, pub):
		match.Status, match.Code, match.Hint, match.Fix = StatusFail, "dkim.mismatch", "dkim.publish", fix
	}
	return append(out, match)
}
