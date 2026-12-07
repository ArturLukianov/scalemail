package posture

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"mime"
	"net"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// MTA-STS (RFC 8461) and TLS-RPT (RFC 8460).

const (
	maxPolicyBytes = 64 << 10
	policyTimeout  = 10 * time.Second
	stsMaxAge      = 31557600
	stsMinMaxAge   = 86400
)

var stsIDRE = regexp.MustCompile(`^[A-Za-z0-9]{1,32}$`)

// STSPolicy is a parsed MTA-STS policy.
type STSPolicy struct {
	Version string
	Mode    string
	MX      []string
	MaxAge  int
}

func parseSTSPolicy(body string) (*STSPolicy, error) {
	pol := &STSPolicy{MaxAge: -1}
	seen := map[string]bool{}
	for _, line := range strings.Split(strings.ReplaceAll(body, "\r\n", "\n"), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			return nil, fmt.Errorf("line %q is not key: value", clip(line, 64))
		}
		k, v = strings.TrimSpace(k), strings.TrimSpace(v)
		if k != "mx" && seen[k] {
			continue // RFC 8461: only the first occurrence counts
		}
		seen[k] = true
		switch k {
		case "version":
			pol.Version = v
		case "mode":
			pol.Mode = v
		case "mx":
			if len(pol.MX) < 32 {
				pol.MX = append(pol.MX, strings.ToLower(strings.TrimSuffix(v, ".")))
			}
		case "max_age":
			n, err := strconv.Atoi(v)
			if err != nil || n < 0 || len(v) > 10 {
				return nil, fmt.Errorf("max_age %q is not a number", clip(v, 32))
			}
			pol.MaxAge = n
		}
	}
	if pol.Version != "STSv1" {
		return nil, errors.New("version is not STSv1")
	}
	switch pol.Mode {
	case "enforce", "testing", "none":
	default:
		return nil, fmt.Errorf("mode %q is not enforce, testing or none", clip(pol.Mode, 32))
	}
	if pol.MaxAge < 0 {
		return nil, errors.New("no max_age")
	}
	if len(pol.MX) == 0 && pol.Mode != "none" {
		return nil, errors.New("no mx lines")
	}
	return pol, nil
}

// stsMatch reports whether an MX host matches a policy pattern: exact, or
// "*.example.com" matching exactly one label to the left.
func stsMatch(pattern, host string) bool {
	pattern, host = strings.ToLower(pattern), strings.ToLower(host)
	if rest, ok := strings.CutPrefix(pattern, "*."); ok {
		i := strings.IndexByte(host, '.')
		return i > 0 && host[i+1:] == rest
	}
	return pattern == host
}

// fetchPolicy gets https://mta-sts.<domain>/.well-known/mta-sts.txt with a
// valid certificate, no redirects and at most 64 KiB.
func (r *runner) fetchPolicy(ctx context.Context, domain string) (string, string, error) {
	host := "mta-sts." + domain
	tr := &http.Transport{
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			h, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			n, _ := strconv.Atoi(port)
			if !strings.EqualFold(h, host) || n != 443 {
				return nil, fmt.Errorf("%w: %s", ErrBlockedAddress, addr)
			}
			if r.stsPort != 0 {
				n = r.stsPort // tests: a listener on a free port
			}
			return r.dial(ctx, h, n)
		},
		TLSClientConfig:        &tls.Config{RootCAs: r.roots, MinVersion: tls.VersionTLS12},
		TLSHandshakeTimeout:    policyTimeout,
		ResponseHeaderTimeout:  policyTimeout,
		DisableKeepAlives:      true,
		Proxy:                  nil,
		MaxResponseHeaderBytes: 16 << 10,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   policyTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+host+"/.well-known/mta-sts.txt", nil)
	if err != nil {
		return "", "", err
	}
	req.Header.Set("User-Agent", "scalemail-posture")
	resp, err := client.Do(req)
	if err != nil {
		return "", "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", "", fmt.Errorf("HTTP status %d (redirects are not followed)", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxPolicyBytes+1))
	if err != nil {
		return "", "", err
	}
	if len(body) > maxPolicyBytes {
		return "", "", fmt.Errorf("policy larger than %d bytes", maxPolicyBytes)
	}
	return string(body), resp.Header.Get("Content-Type"), nil
}

func (r *runner) checkMTASTS(ctx context.Context, domain string, hosts []mxHost) []Check {
	name := "_mta-sts." + domain
	ck := func(n string, st Status, code string, params map[string]string) Check {
		return Check{Family: FamilyMTASTS, Name: n, Target: domain, Status: st, Code: code, Params: params}
	}
	resp, err := r.res.Query(ctx, name, TypeTXT)
	if err != nil {
		return []Check{ck("record", StatusUnknown, "dns.error", p("error", err.Error()))}
	}
	var recs []string
	for _, rr := range resp.Of(TypeTXT) {
		if strings.HasPrefix(rr.Text, "v=STSv1") {
			recs = append(recs, rr.Text)
		}
	}
	id := time.Now().UTC().Format("20060102150405")
	switch len(recs) {
	case 0:
		c := ck("record", StatusWarn, "mta_sts.missing", nil)
		c.Hint = "mta_sts.publish"
		c.Fix = &Fix{Name: name, Type: "TXT", Value: "v=STSv1; id=" + id}
		return []Check{c}
	case 1:
	default:
		c := ck("record", StatusFail, "mta_sts.multiple", p("count", strconv.Itoa(len(recs))))
		c.Hint, c.Records = "mta_sts.keep_one", clipRecords(recs)
		return []Check{c}
	}
	tags, err := parseTags(recs[0])
	rc := ck("record", StatusOK, "mta_sts.present", nil)
	rc.Records = clipRecords(recs)
	if err != nil || tags["v"] != "STSv1" || !stsIDRE.MatchString(tags["id"]) {
		rc.Status, rc.Code, rc.Hint = StatusFail, "mta_sts.bad_record", "mta_sts.publish"
		rc.Fix = &Fix{Name: name, Type: "TXT", Value: "v=STSv1; id=" + id}
		return []Check{rc}
	}
	rc.Params = p("id", tags["id"])
	out := []Check{rc}

	body, ctype, err := r.fetchPolicy(ctx, domain)
	pc := ck("policy", StatusOK, "mta_sts.policy_ok", p("url", "https://mta-sts."+domain+"/.well-known/mta-sts.txt"))
	if err != nil {
		code := "mta_sts.fetch_failed"
		if errors.Is(err, ErrBlockedAddress) {
			pc.Status = StatusUnknown
			code = "tls.blocked_address"
		} else {
			pc.Status = StatusFail
		}
		pc.Code, pc.Hint = code, "mta_sts.serve_policy"
		pc.Params["error"] = clip(err.Error(), 300)
		return append(out, pc)
	}
	pc.Records = clipRecords(strings.Split(strings.TrimSpace(strings.ReplaceAll(body, "\r\n", "\n")), "\n"))
	if mt, _, _ := mime.ParseMediaType(ctype); mt != "text/plain" {
		c := ck("content_type", StatusWarn, "mta_sts.content_type", p("type", ctype))
		c.Hint = "mta_sts.serve_policy"
		out = append(out, c)
	}
	pol, err := parseSTSPolicy(body)
	if err != nil {
		pc.Status, pc.Code, pc.Hint = StatusFail, "mta_sts.policy_invalid", "mta_sts.serve_policy"
		pc.Params["error"] = err.Error()
		return append(out, pc)
	}
	out = append(out, pc)
	mode := ck("mode", StatusOK, "mta_sts.mode_enforce", p("mode", pol.Mode))
	switch pol.Mode {
	case "testing":
		mode.Status, mode.Code, mode.Hint = StatusWarn, "mta_sts.mode_testing", "mta_sts.enforce"
	case "none":
		mode.Status, mode.Code, mode.Hint = StatusWarn, "mta_sts.mode_none", "mta_sts.enforce"
	}
	out = append(out, mode)
	age := ck("max_age", StatusOK, "mta_sts.max_age_ok", p("max_age", strconv.Itoa(pol.MaxAge)))
	switch {
	case pol.MaxAge > stsMaxAge:
		age.Status, age.Code = StatusWarn, "mta_sts.max_age_long"
	case pol.MaxAge < stsMinMaxAge:
		age.Status, age.Code, age.Hint = StatusWarn, "mta_sts.max_age_short", "mta_sts.longer_max_age"
	}
	out = append(out, age)
	if pol.Mode != "none" {
		for _, h := range hosts {
			c := ck("mx", StatusOK, "mta_sts.mx_match", p("host", h.Host, "patterns", strings.Join(pol.MX, ", ")))
			c.Target = h.Host
			ok := false
			for _, pat := range pol.MX {
				if stsMatch(pat, h.Host) {
					ok = true
				}
			}
			if !ok {
				c.Status, c.Code, c.Hint = StatusFail, "mta_sts.mx_mismatch", "mta_sts.add_mx"
			}
			out = append(out, c)
		}
	}
	return out
}

func (r *runner) checkTLSRPT(ctx context.Context, domain string) []Check {
	name := "_smtp._tls." + domain
	c := Check{Family: FamilyTLSRPT, Name: "record", Target: domain}
	resp, err := r.res.Query(ctx, name, TypeTXT)
	if err != nil {
		c.Status, c.Code, c.Params = StatusUnknown, "dns.error", p("error", err.Error())
		return []Check{c}
	}
	var recs []string
	for _, rr := range resp.Of(TypeTXT) {
		if strings.HasPrefix(rr.Text, "v=TLSRPTv1") {
			recs = append(recs, rr.Text)
		}
	}
	suggest := ""
	if len(r.reportAddrs) > 0 {
		addr := r.reportAddrs[len(r.reportAddrs)-1]
		for _, a := range r.reportAddrs {
			if strings.Contains(a, "tls") {
				addr = a
			}
		}
		suggest = "v=TLSRPTv1; rua=mailto:" + addr
	}
	c.Records = clipRecords(recs)
	switch len(recs) {
	case 0:
		c.Status, c.Code, c.Hint = StatusWarn, "tls_rpt.missing", "tls_rpt.publish"
		if suggest != "" {
			c.Fix = &Fix{Name: name, Type: "TXT", Value: suggest}
		}
		return []Check{c}
	case 1:
	default:
		c.Status, c.Code, c.Hint = StatusFail, "tls_rpt.multiple", "tls_rpt.keep_one"
		return []Check{c}
	}
	tags, err := parseTags(recs[0])
	if err != nil || tags["v"] != "TLSRPTv1" {
		c.Status, c.Code, c.Hint = StatusFail, "tls_rpt.bad_record", "tls_rpt.publish"
		if suggest != "" {
			c.Fix = &Fix{Name: name, Type: "TXT", Value: suggest}
		}
		return []Check{c}
	}
	var good []string
	for _, u := range strings.Split(tags["rua"], ",") {
		u = strings.TrimSpace(u)
		l := strings.ToLower(u)
		if strings.HasPrefix(l, "mailto:") || strings.HasPrefix(l, "https://") {
			good = append(good, u)
		}
	}
	if len(good) == 0 {
		c.Status, c.Code, c.Hint = StatusFail, "tls_rpt.no_rua", "tls_rpt.publish"
		if suggest != "" {
			c.Fix = &Fix{Name: name, Type: "TXT", Value: suggest}
		}
		return []Check{c}
	}
	c.Status, c.Code, c.Params = StatusOK, "tls_rpt.present", p("rua", strings.Join(good, ", "))
	return []Check{c}
}
