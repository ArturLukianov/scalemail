// Package posture checks the mail security records of the organisation's
// own domains (SPF, DKIM, DMARC, MX, TLS on the MX hosts and configured
// endpoints, MTA-STS, TLS-RPT, DNSSEC and DANE, reverse DNS, optionally
// DNSBL listings of the outbound addresses), keeps the results with their
// history, and takes in the DMARC aggregate and TLS reports others send
// about these domains.
//
// Every target comes from the configuration: the own domains, their MX
// hosts, configured endpoints and outbound addresses. Nothing is derived
// from mail. Connections go through a guard that refuses loopback,
// private and link-local addresses unless allow_private_cidrs covers them.
package posture

import (
	"slices"
	"strings"
	"time"
)

// Status of one check.
type Status string

const (
	StatusOK      Status = "ok"
	StatusInfo    Status = "info"
	StatusWarn    Status = "warn"
	StatusFail    Status = "fail"
	StatusUnknown Status = "unknown" // the check could not be made (DNS failure, timeout)
)

// rank orders statuses from best to worst for the overall status of a
// family or domain. Info is as good as ok: it reports, it does not judge.
func (s Status) rank() int {
	switch s {
	case StatusOK, StatusInfo:
		return 0
	case StatusUnknown:
		return 1
	case StatusWarn:
		return 2
	case StatusFail:
		return 3
	}
	return 1
}

// Worse says whether a is worse than b.
func Worse(a, b Status) bool { return a.rank() > b.rank() }

// Bad says whether the status needs the operator's attention.
func (s Status) Bad() bool { return s == StatusWarn || s == StatusFail }

// Families, one tile each in the console.
const (
	FamilySPF    = "spf"
	FamilyDKIM   = "dkim"
	FamilyDMARC  = "dmarc"
	FamilyMX     = "mx"
	FamilyTLS    = "tls"
	FamilyMTASTS = "mta_sts"
	FamilyTLSRPT = "tls_rpt"
	FamilyDNSSEC = "dnssec"
	FamilyPTR    = "ptr"
	FamilyDNSBL  = "dnsbl"
)

// Families in display order.
var Families = []string{FamilySPF, FamilyDKIM, FamilyDMARC, FamilyMX, FamilyTLS, FamilyMTASTS, FamilyTLSRPT, FamilyDNSSEC, FamilyPTR, FamilyDNSBL}

// Check is the result of one sub-check, e.g. "spf/all" or
// "tls/expiry" for mail.corp.test:25.
//
// Code is a stable machine code ("spf.softfail_all") the console
// translates with Params; Hint is the remediation, a code with parameters,
// and Fix the exact record to publish when it can be computed. Records
// are the raw DNS records or policy lines seen. Everything here may come
// from DNS or a remote server: plain text, never markup.
type Check struct {
	Family     string            `json:"family"`
	Name       string            `json:"name"`
	Target     string            `json:"target"`
	Status     Status            `json:"status"`
	Code       string            `json:"code"`
	Params     map[string]string `json:"params,omitempty"`
	Hint       string            `json:"hint,omitempty"`
	HintParams map[string]string `json:"hint_params,omitempty"`
	Fix        *Fix              `json:"fix,omitempty"`
	Records    []string          `json:"records,omitempty"`
	Cert       *CertInfo         `json:"cert,omitempty"`
}

// Fix is a record to publish.
type Fix struct {
	Name  string `json:"name"` // owner name, e.g. _dmarc.corp.test
	Type  string `json:"type"` // TXT, TLSA, ...
	Value string `json:"value"`
}

// Key identifies a check across runs.
func (c Check) Key() string { return c.Family + "/" + c.Name + "/" + c.Target }

// CertInfo describes a presented certificate.
type CertInfo struct {
	Subject    string    `json:"subject"`
	Issuer     string    `json:"issuer"`
	SANs       []string  `json:"sans,omitempty"`
	NotBefore  time.Time `json:"not_before"`
	NotAfter   time.Time `json:"not_after"`
	DaysLeft   int       `json:"days_left"`
	KeyType    string    `json:"key_type"`
	KeyBits    int       `json:"key_bits,omitempty"`
	SigAlg     string    `json:"sig_alg"`
	TLSVersion string    `json:"tls_version,omitempty"`
	Cipher     string    `json:"cipher,omitempty"`
	ChainValid bool      `json:"chain_valid"`
	ChainError string    `json:"chain_error,omitempty"`
	NameMatch  bool      `json:"name_match"`
	SHA256     string    `json:"sha256"`
}

// p builds a parameter map from pairs.
func p(kv ...string) map[string]string {
	if len(kv) == 0 {
		return nil
	}
	m := make(map[string]string, len(kv)/2)
	for i := 0; i+1 < len(kv); i += 2 {
		m[kv[i]] = clip(kv[i+1], 512)
	}
	return m
}

// clip bounds a string from DNS or a remote server for storage.
func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "?")
	if len(s) <= n {
		return s
	}
	cut := n
	for cut > 0 && (s[cut]&0xC0) == 0x80 {
		cut--
	}
	return s[:cut] + "..."
}

// clipRecords bounds raw records for storage.
func clipRecords(rs []string) []string {
	out := make([]string, 0, min(len(rs), 20))
	for i, r := range rs {
		if i == 20 {
			break
		}
		out = append(out, clip(r, 2048))
	}
	return out
}

// Overall is the worst status among checks (ok for none).
func Overall(cs []Check) Status {
	st := StatusOK
	for _, c := range cs {
		if Worse(c.Status, st) {
			st = c.Status
		}
	}
	return st
}

// worstOf returns the check that decides a family's tile: the worst, and
// among equals the first.
func worstOf(cs []Check) *Check {
	var w *Check
	for i := range cs {
		if w == nil || Worse(cs[i].Status, w.Status) {
			w = &cs[i]
		}
	}
	return w
}

// SortChecks orders checks by family (display order), then name, then target.
func SortChecks(cs []Check) {
	idx := func(f string) int {
		if i := slices.Index(Families, f); i >= 0 {
			return i
		}
		return len(Families)
	}
	slices.SortStableFunc(cs, func(a, b Check) int {
		if d := idx(a.Family) - idx(b.Family); d != 0 {
			return d
		}
		if d := strings.Compare(a.Name, b.Name); d != 0 {
			return d
		}
		return strings.Compare(a.Target, b.Target)
	})
}
