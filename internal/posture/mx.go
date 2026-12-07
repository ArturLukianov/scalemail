package posture

import (
	"context"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

const maxMXHosts = 10

// mxHost is one MX target with its addresses.
type mxHost struct {
	Host  string
	Pref  uint16
	Addrs []netip.Addr
}

// checkMX looks up the MX records: present, each target a name with
// addresses and not a CNAME. A null MX (RFC 7505) says the domain takes no
// mail; the TLS and MTA-STS checks are then skipped.
func (r *runner) checkMX(ctx context.Context, domain string) ([]Check, []mxHost, bool) {
	ck := func(n, target string, st Status, code string, params map[string]string) Check {
		return Check{Family: FamilyMX, Name: n, Target: target, Status: st, Code: code, Params: params}
	}
	resp, err := r.res.Query(ctx, domain, TypeMX)
	if err != nil {
		return []Check{ck("records", domain, StatusUnknown, "dns.error", p("error", err.Error()))}, nil, false
	}
	mxs := resp.Of(TypeMX)
	var raw []string
	for _, m := range mxs {
		raw = append(raw, strconv.Itoa(int(m.Pref))+" "+m.Host+".")
	}
	if resp.Rcode == RcodeNXDomain {
		c := ck("records", domain, StatusFail, "mx.nxdomain", nil)
		return []Check{c}, nil, false
	}
	if len(mxs) == 0 {
		c := ck("records", domain, StatusWarn, "mx.missing", nil)
		c.Hint = "mx.publish"
		return []Check{c}, nil, false
	}
	if len(mxs) == 1 && (mxs[0].Host == "" || mxs[0].Host == ".") {
		c := ck("records", domain, StatusInfo, "mx.null", nil)
		c.Records = clipRecords(raw)
		return []Check{c}, nil, true
	}
	slices.SortStableFunc(mxs, func(a, b RR) int { return int(a.Pref) - int(b.Pref) })
	rc := ck("records", domain, StatusOK, "mx.present", p("count", strconv.Itoa(len(mxs))))
	rc.Records = clipRecords(raw)
	out := []Check{rc}
	var hosts []mxHost
	for i, m := range mxs {
		if i == maxMXHosts {
			break
		}
		if m.Host == "" {
			c := ck("host", domain+" .", StatusFail, "mx.null_mixed", nil)
			out = append(out, c)
			continue
		}
		c := ck("host", m.Host, StatusOK, "mx.host_ok", p("host", m.Host, "pref", strconv.Itoa(int(m.Pref))))
		h := mxHost{Host: m.Host, Pref: m.Pref}
		if cr, err := r.res.Query(ctx, m.Host, TypeCNAME); err == nil && len(cr.Of(TypeCNAME)) > 0 {
			c.Status, c.Code, c.Hint = StatusFail, "mx.cname", "mx.no_cname"
			c.Params["cname"] = cr.Of(TypeCNAME)[0].Host
		}
		addrs, err := r.lookupAddrs(ctx, m.Host)
		switch {
		case err != nil:
			c.Status, c.Code, c.Params["error"] = StatusUnknown, "dns.error", err.Error()
		case len(addrs) == 0:
			c.Status, c.Code, c.Hint = StatusFail, "mx.no_address", "mx.add_address"
		default:
			var as []string
			for _, a := range addrs {
				as = append(as, a.String())
			}
			c.Params["addresses"] = strings.Join(as, ", ")
			h.Addrs = addrs
		}
		out = append(out, c)
		hosts = append(hosts, h)
	}
	return out, hosts, false
}

// lookupAddrs returns the A and AAAA addresses of a host.
func (r *runner) lookupAddrs(ctx context.Context, host string) ([]netip.Addr, error) {
	var out []netip.Addr
	var firstErr error
	ok := false
	for _, t := range []uint16{TypeA, TypeAAAA} {
		resp, err := r.res.Query(ctx, host, t)
		if err != nil {
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		ok = true
		for _, rr := range resp.Of(t) {
			out = append(out, rr.IP)
		}
	}
	if !ok {
		return nil, firstErr
	}
	return out, nil
}

// checkPTR: every outbound address has a PTR name that resolves back to
// it (forward-confirmed reverse DNS), which receivers expect of a sender.
func (r *runner) checkPTR(ctx context.Context) []Check {
	var out []Check
	for _, ip := range r.outbound {
		c := Check{Family: FamilyPTR, Name: "ptr", Target: ip.String(), Status: StatusOK, Code: "ptr.ok", Params: p("ip", ip.String())}
		resp, err := r.res.Query(ctx, ReverseName(ip), TypePTR)
		if err != nil {
			c.Status, c.Code, c.Params["error"] = StatusUnknown, "dns.error", err.Error()
			out = append(out, c)
			continue
		}
		names := resp.Of(TypePTR)
		var raw []string
		for _, n := range names {
			raw = append(raw, n.Host)
		}
		c.Records = clipRecords(raw)
		if len(names) == 0 {
			c.Status, c.Code, c.Hint = StatusFail, "ptr.missing", "ptr.publish"
			out = append(out, c)
			continue
		}
		confirmed := ""
		for i, n := range names {
			if i == 5 {
				break
			}
			addrs, err := r.lookupAddrs(ctx, n.Host)
			if err == nil && slices.Contains(addrs, ip) {
				confirmed = n.Host
				break
			}
		}
		c.Params["name"] = names[0].Host
		if confirmed == "" {
			c.Status, c.Code, c.Hint = StatusFail, "ptr.not_confirmed", "ptr.forward"
		} else {
			c.Params["name"] = confirmed
		}
		out = append(out, c)
	}
	return out
}

// checkDNSBL looks the outbound addresses up in the configured zones. Off
// unless zones are configured: each query tells the zone operator which
// addresses we care about.
func (r *runner) checkDNSBL(ctx context.Context) []Check {
	var out []Check
	for _, ip := range r.outbound {
		for _, zone := range r.dnsbl {
			c := Check{Family: FamilyDNSBL, Name: "listing", Target: ip.String() + " " + zone, Status: StatusOK, Code: "dnsbl.clean", Params: p("ip", ip.String(), "zone", zone)}
			name := reversedLabels(ip) + zone
			resp, err := r.res.Query(ctx, name, TypeA)
			switch {
			case err != nil:
				c.Status, c.Code, c.Params["error"] = StatusUnknown, "dns.error", err.Error()
			case len(resp.Of(TypeA)) > 0:
				a := resp.Of(TypeA)[0].IP
				c.Params["answer"] = a.String()
				// 127.255.255.x answers mean the zone refused the query
				// (public resolver, over quota), not a listing.
				if a.Is4() && a.As4()[0] == 127 && a.As4()[1] == 255 && a.As4()[2] == 255 {
					c.Status, c.Code = StatusUnknown, "dnsbl.refused"
				} else if a.Is4() && a.As4()[0] == 127 {
					c.Status, c.Code, c.Hint = StatusFail, "dnsbl.listed", "dnsbl.delist"
					if tr, err := r.res.Query(ctx, name, TypeTXT); err == nil {
						var raw []string
						for _, rr := range tr.Of(TypeTXT) {
							raw = append(raw, rr.Text)
						}
						c.Records = clipRecords(raw)
					}
				} else {
					c.Status, c.Code = StatusUnknown, "dnsbl.odd_answer"
				}
			}
			out = append(out, c)
		}
	}
	return out
}
