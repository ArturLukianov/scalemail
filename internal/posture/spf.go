package posture

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"regexp"
	"strconv"
	"strings"
)

// SPF (RFC 7208): one v=spf1 record, valid syntax, a strict terminal
// "all", at most 10 DNS-querying terms and 2 void lookups over the whole
// include tree, and the configured outbound addresses authorised.

const (
	spfMaxLookups  = 10 // RFC 7208 section 4.6.4
	spfMaxVoids    = 2
	spfMaxDepth    = 10 // include/redirect nesting the walk follows
	spfMaxQueries  = 60 // DNS queries one domain's SPF check may make
	spfMaxMXHosts  = 10
	spfMaxTerms    = 64
	spfMaxRecordSz = 4096
)

type spfTerm struct {
	qual   byte // + - ~ ?
	mech   string
	domain string // include, a, mx, exists, ptr: the domain-spec, may be empty
	prefix netip.Prefix
	cidr4  int // a, mx: dual CIDR lengths, -1 for none
	cidr6  int
}

type spfRecord struct {
	raw      string
	terms    []spfTerm
	redirect string
	all      *spfTerm
	hasPTR   bool
}

var (
	spfMechRE = regexp.MustCompile(`^([+\-~?]?)([a-zA-Z0-9]+)(?::([^/]*))?((?:/[0-9]+)?(?://[0-9]+)?)$`)
	spfModRE  = regexp.MustCompile(`^([a-zA-Z][a-zA-Z0-9_.\-]*)=(.*)$`)
)

// isSPF says whether a TXT record is an SPF record.
func isSPF(txt string) bool {
	l := strings.ToLower(txt)
	return l == "v=spf1" || strings.HasPrefix(l, "v=spf1 ")
}

func parseSPF(raw string) (*spfRecord, error) {
	if len(raw) > spfMaxRecordSz {
		return nil, errors.New("record too long")
	}
	if !isSPF(raw) {
		return nil, errors.New("does not start with v=spf1")
	}
	rec := &spfRecord{raw: raw}
	fields := strings.Fields(raw)[1:]
	if len(fields) > spfMaxTerms {
		return nil, fmt.Errorf("more than %d terms", spfMaxTerms)
	}
	seenExp := false
	for _, f := range fields {
		if m := spfModRE.FindStringSubmatch(f); m != nil && !strings.ContainsAny(m[1], ":/") {
			switch strings.ToLower(m[1]) {
			case "redirect":
				if rec.redirect != "" {
					return nil, errors.New("redirect= given twice")
				}
				if m[2] == "" {
					return nil, errors.New("redirect= without a domain")
				}
				rec.redirect = strings.ToLower(strings.TrimSuffix(m[2], "."))
			case "exp":
				if seenExp {
					return nil, errors.New("exp= given twice")
				}
				seenExp = true
			}
			continue // unknown modifiers are ignored (RFC 7208 section 6)
		}
		m := spfMechRE.FindStringSubmatch(f)
		if m == nil {
			return nil, fmt.Errorf("term %q is not valid", clip(f, 64))
		}
		t := spfTerm{qual: '+', mech: strings.ToLower(m[2]), domain: strings.ToLower(strings.TrimSuffix(m[3], ".")), cidr4: -1, cidr6: -1}
		if m[1] != "" {
			t.qual = m[1][0]
		}
		hasArg := strings.Contains(f, ":")
		cidr := m[4]
		switch t.mech {
		case "all":
			if hasArg || cidr != "" {
				return nil, fmt.Errorf("term %q: all takes no argument", f)
			}
		case "include", "exists":
			if t.domain == "" || cidr != "" {
				return nil, fmt.Errorf("term %q needs a domain and no prefix length", f)
			}
		case "a", "mx":
			if hasArg && t.domain == "" {
				return nil, fmt.Errorf("term %q has an empty domain", f)
			}
			if err := parseDualCIDR(cidr, &t); err != nil {
				return nil, fmt.Errorf("term %q: %v", f, err)
			}
		case "ptr":
			if cidr != "" {
				return nil, fmt.Errorf("term %q: ptr takes no prefix length", f)
			}
			rec.hasPTR = true
		case "ip4", "ip6":
			if !hasArg {
				return nil, fmt.Errorf("term %q needs an address", f)
			}
			a, err := netip.ParseAddr(m[3])
			if err != nil || (t.mech == "ip4") != a.Is4() {
				return nil, fmt.Errorf("term %q: bad address", f)
			}
			bits := a.BitLen()
			if cidr != "" {
				if strings.Contains(cidr, "//") {
					return nil, fmt.Errorf("term %q: bad prefix length", f)
				}
				n, err := strconv.Atoi(cidr[1:])
				if err != nil || n < 0 || n > a.BitLen() {
					return nil, fmt.Errorf("term %q: bad prefix length", f)
				}
				bits = n
			}
			t.prefix, _ = a.Prefix(bits)
			t.domain = ""
		default:
			return nil, fmt.Errorf("unknown mechanism %q", t.mech)
		}
		if t.domain != "" && !strings.Contains(t.domain, "%") && !validDomainSpec(t.domain) {
			return nil, fmt.Errorf("term %q: bad domain", clip(f, 64))
		}
		rec.terms = append(rec.terms, t)
		if t.mech == "all" && rec.all == nil {
			tt := t
			rec.all = &tt
		}
	}
	return rec, nil
}

func parseDualCIDR(s string, t *spfTerm) error {
	if s == "" {
		return nil
	}
	v4, v6, dual := strings.Cut(s, "//")
	if v4 != "" {
		n, err := strconv.Atoi(strings.TrimPrefix(v4, "/"))
		if err != nil || n < 0 || n > 32 {
			return errors.New("bad IPv4 prefix length")
		}
		t.cidr4 = n
	}
	if dual {
		n, err := strconv.Atoi(v6)
		if err != nil || n < 0 || n > 128 {
			return errors.New("bad IPv6 prefix length")
		}
		t.cidr6 = n
	}
	return nil
}

func validDomainSpec(d string) bool {
	if len(d) > 253 || !strings.Contains(d, ".") {
		return false
	}
	for _, l := range strings.Split(d, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
	}
	return true
}

// spfWalker evaluates one domain's SPF tree with a memo of DNS answers.
type spfWalker struct {
	ctx     context.Context
	res     Resolver
	memo    map[string]Response
	errs    map[string]error
	queries int
	records []string // "domain: record" for every record seen
	lookups int
	voids   int
	voidOf  []string
	loopAt  string
	missing []string // include/redirect targets without an SPF record
	multi   []string // include/redirect targets with several
	dnsErr  error
	hasPTR  bool
	macro   bool
	// truncated: the walk stopped at the depth or query cap, so the real
	// count is higher than lookups.
	truncated bool
}

func newSPFWalker(ctx context.Context, res Resolver) *spfWalker {
	return &spfWalker{ctx: ctx, res: res, memo: map[string]Response{}, errs: map[string]error{}}
}

var errSPFBudget = errors.New("SPF evaluation query budget used up")

func (w *spfWalker) q(name string, t uint16) (Response, error) {
	k := strings.ToLower(name) + "/" + strconv.Itoa(int(t))
	if r, ok := w.memo[k]; ok {
		return r, nil
	}
	if err, ok := w.errs[k]; ok {
		return Response{}, err
	}
	if w.queries >= spfMaxQueries {
		return Response{}, errSPFBudget
	}
	w.queries++
	r, err := w.res.Query(w.ctx, name, t)
	if err != nil {
		w.errs[k] = err
		if w.dnsErr == nil {
			w.dnsErr = err
		}
		return Response{}, err
	}
	w.memo[k] = r
	return r, nil
}

// spfRecords returns the SPF records at a domain.
func (w *spfWalker) spfRecords(domain string) ([]string, Response, error) {
	r, err := w.q(domain, TypeTXT)
	if err != nil {
		return nil, r, err
	}
	var out []string
	for _, rr := range r.Of(TypeTXT) {
		if isSPF(rr.Text) {
			out = append(out, rr.Text)
		}
	}
	return out, r, nil
}

func (w *spfWalker) void(name string) {
	w.voids++
	w.voidOf = append(w.voidOf, name)
}

// count walks the tree from rec (at domain) and counts the DNS-querying
// terms and void lookups as a receiver would.
func (w *spfWalker) count(domain string, rec *spfRecord, stack []string) {
	if rec.hasPTR {
		w.hasPTR = true
	}
	if len(stack) > spfMaxDepth {
		// Deeper than any valid record allows (each level costs a lookup).
		w.truncated = true
		return
	}
	follow := func(target string) {
		if strings.Contains(target, "%") {
			w.macro = true
			return
		}
		for _, s := range stack {
			if s == target {
				if w.loopAt == "" {
					w.loopAt = target
				}
				return
			}
		}
		recs, r, err := w.spfRecords(target)
		if err != nil {
			return
		}
		if r.Rcode == RcodeNXDomain || len(r.Of(TypeTXT)) == 0 {
			w.void(target)
		}
		switch len(recs) {
		case 0:
			w.missing = append(w.missing, target)
			return
		case 1:
		default:
			w.multi = append(w.multi, target)
			return
		}
		w.records = append(w.records, target+": "+recs[0])
		sub, err := parseSPF(recs[0])
		if err != nil {
			w.missing = append(w.missing, target)
			return
		}
		w.count(target, sub, append(stack, target))
	}
	for _, t := range rec.terms {
		target := t.domain
		if target == "" {
			target = domain
		}
		switch t.mech {
		case "include":
			w.lookups++
			follow(target)
		case "a":
			w.lookups++
			if strings.Contains(target, "%") {
				w.macro = true
				continue
			}
			ra, err1 := w.q(target, TypeA)
			r6, err2 := w.q(target, TypeAAAA)
			if err1 == nil && err2 == nil && ra.Void(TypeA) && r6.Void(TypeAAAA) {
				w.void(target)
			}
		case "mx":
			w.lookups++
			if strings.Contains(target, "%") {
				w.macro = true
				continue
			}
			r, err := w.q(target, TypeMX)
			if err != nil {
				continue
			}
			if r.Void(TypeMX) {
				w.void(target)
				continue
			}
			for i, mx := range r.Of(TypeMX) {
				if i == spfMaxMXHosts || mx.Host == "" {
					break
				}
				ra, err1 := w.q(mx.Host, TypeA)
				r6, err2 := w.q(mx.Host, TypeAAAA)
				if err1 == nil && err2 == nil && ra.Void(TypeA) && r6.Void(TypeAAAA) {
					w.void(mx.Host)
				}
			}
		case "ptr":
			w.lookups++
		case "exists":
			w.lookups++
			if strings.Contains(target, "%") {
				w.macro = true
			}
		}
	}
	if rec.redirect != "" && rec.all == nil {
		w.lookups++
		follow(rec.redirect)
	}
}

// effectiveAll is the "all" term that ends evaluation: the record's own,
// or the one of its redirect target.
func (w *spfWalker) effectiveAll(rec *spfRecord, depth int) (*spfTerm, string) {
	if rec.all != nil {
		return rec.all, ""
	}
	if rec.redirect == "" || depth >= spfMaxDepth || strings.Contains(rec.redirect, "%") {
		return nil, rec.redirect
	}
	recs, _, err := w.spfRecords(rec.redirect)
	if err != nil || len(recs) != 1 {
		return nil, rec.redirect
	}
	sub, err := parseSPF(recs[0])
	if err != nil {
		return nil, rec.redirect
	}
	t, _ := w.effectiveAll(sub, depth+1)
	return t, rec.redirect
}

// SPF evaluation results.
const (
	spfPass      = "pass"
	spfFail      = "fail"
	spfSoftFail  = "softfail"
	spfNeutral   = "neutral"
	spfNone      = "none"
	spfPermError = "permerror"
	spfUnknown   = "unknown" // the walk could not decide (macro, ptr, DNS failure)
)

func qualResult(q byte) string {
	switch q {
	case '-':
		return spfFail
	case '~':
		return spfSoftFail
	case '?':
		return spfNeutral
	}
	return spfPass
}

// eval decides what a receiver would conclude for mail from ip.
func (w *spfWalker) eval(domain string, rec *spfRecord, ip netip.Addr, depth int) string {
	if depth > spfMaxDepth {
		return spfPermError
	}
	ip = ip.Unmap()
	inAddrs := func(name string, c4, c6 int) (bool, bool) {
		var hit bool
		for _, t := range []uint16{TypeA, TypeAAAA} {
			r, err := w.q(name, t)
			if err != nil {
				return false, false
			}
			for _, rr := range r.Of(t) {
				bits := rr.IP.BitLen()
				if rr.IP.Is4() && c4 >= 0 {
					bits = c4
				}
				if rr.IP.Is6() && c6 >= 0 {
					bits = c6
				}
				if pf, err := rr.IP.Prefix(bits); err == nil && pf.Contains(ip) {
					hit = true
				}
			}
		}
		return hit, true
	}
	for _, t := range rec.terms {
		target := t.domain
		if target == "" {
			target = domain
		}
		if strings.Contains(target, "%") && t.mech != "ip4" && t.mech != "ip6" && t.mech != "all" {
			return spfUnknown
		}
		var match bool
		switch t.mech {
		case "all":
			match = true
		case "ip4", "ip6":
			match = t.prefix.Contains(ip)
		case "a":
			hit, ok := inAddrs(target, t.cidr4, t.cidr6)
			if !ok {
				return spfUnknown
			}
			match = hit
		case "mx":
			r, err := w.q(target, TypeMX)
			if err != nil {
				return spfUnknown
			}
			for i, mx := range r.Of(TypeMX) {
				if i == spfMaxMXHosts {
					break
				}
				hit, ok := inAddrs(mx.Host, t.cidr4, t.cidr6)
				if !ok {
					return spfUnknown
				}
				if hit {
					match = true
					break
				}
			}
		case "include":
			recs, _, err := w.spfRecords(target)
			if err != nil {
				return spfUnknown
			}
			if len(recs) != 1 {
				return spfPermError
			}
			sub, err := parseSPF(recs[0])
			if err != nil {
				return spfPermError
			}
			switch w.eval(target, sub, ip, depth+1) {
			case spfPass:
				match = true
			case spfPermError, spfNone:
				return spfPermError
			case spfUnknown:
				return spfUnknown
			}
		case "exists":
			r, err := w.q(target, TypeA)
			if err != nil {
				return spfUnknown
			}
			match = len(r.Of(TypeA)) > 0
		case "ptr":
			return spfUnknown
		}
		if match {
			return qualResult(t.qual)
		}
	}
	if rec.redirect != "" {
		if strings.Contains(rec.redirect, "%") {
			return spfUnknown
		}
		recs, _, err := w.spfRecords(rec.redirect)
		if err != nil {
			return spfUnknown
		}
		if len(recs) != 1 {
			return spfPermError
		}
		sub, err := parseSPF(recs[0])
		if err != nil {
			return spfPermError
		}
		return w.eval(rec.redirect, sub, ip, depth+1)
	}
	return spfNeutral
}

// spfWithIPs returns the record with ip4:/ip6: terms for the addresses
// inserted before the terminal all (and the all made strict).
func spfWithIPs(raw string, ips []netip.Addr) string {
	fields := strings.Fields(raw)
	var add []string
	for _, ip := range ips {
		if ip.Is4() {
			add = append(add, "ip4:"+ip.String())
		} else {
			add = append(add, "ip6:"+ip.String())
		}
	}
	out := []string{fields[0]}
	inserted := false
	for _, f := range fields[1:] {
		l := strings.ToLower(f)
		if !inserted && (l == "all" || len(l) == 4 && strings.HasSuffix(l, "all")) {
			out = append(out, add...)
			inserted = true
		}
		out = append(out, f)
	}
	if !inserted {
		out = append(out, add...)
	}
	return strings.Join(out, " ")
}

// spfStrict replaces the terminal all with -all, or appends -all.
func spfStrict(raw string) string {
	fields := strings.Fields(raw)
	for i, f := range fields {
		l := strings.ToLower(f)
		if l == "all" || len(l) == 4 && strings.HasSuffix(l, "all") {
			fields[i] = "-all"
			return strings.Join(fields[:i+1], " ")
		}
	}
	return strings.Join(append(fields, "-all"), " ")
}

func (r *runner) checkSPF(ctx context.Context, domain string) []Check {
	w := newSPFWalker(ctx, r.res)
	ck := func(name string, st Status, code string, params map[string]string) Check {
		return Check{Family: FamilySPF, Name: name, Target: domain, Status: st, Code: code, Params: params}
	}
	recs, resp, err := w.spfRecords(domain)
	if err != nil {
		return []Check{ck("record", StatusUnknown, "dns.error", p("error", err.Error()))}
	}
	var txts []string
	for _, rr := range resp.Of(TypeTXT) {
		txts = append(txts, rr.Text)
	}
	suggest := "v=spf1 mx -all"
	if len(r.outbound) > 0 {
		suggest = spfWithIPs("v=spf1 mx -all", r.outbound)
	}
	switch len(recs) {
	case 0:
		c := ck("record", StatusFail, "spf.missing", nil)
		c.Hint, c.Fix, c.Records = "spf.publish", &Fix{Name: domain, Type: "TXT", Value: suggest}, clipRecords(txts)
		return []Check{c}
	case 1:
	default:
		c := ck("record", StatusFail, "spf.multiple", p("count", strconv.Itoa(len(recs))))
		c.Hint, c.Records = "spf.merge", clipRecords(recs)
		return []Check{c}
	}
	raw := recs[0]
	rc := ck("record", StatusOK, "spf.present", nil)
	rc.Records = clipRecords([]string{raw})
	out := []Check{rc}
	rec, err := parseSPF(raw)
	if err != nil {
		c := ck("syntax", StatusFail, "spf.syntax", p("error", err.Error()))
		c.Hint, c.Records = "spf.fix_syntax", rc.Records
		return append(out, c)
	}
	out = append(out, ck("syntax", StatusOK, "spf.syntax_ok", nil))

	// Terminal all.
	all, via := w.effectiveAll(rec, 0)
	switch {
	case all == nil:
		c := ck("all", StatusFail, "spf.all_missing", p("redirect", via))
		c.Hint, c.Fix = "spf.strict_all", &Fix{Name: domain, Type: "TXT", Value: spfStrict(raw)}
		out = append(out, c)
	case all.qual == '-':
		out = append(out, ck("all", StatusOK, "spf.all_fail", p("redirect", via)))
	case all.qual == '~':
		c := ck("all", StatusWarn, "spf.all_softfail", p("redirect", via))
		c.Hint = "spf.strict_all"
		if via == "" {
			c.Fix = &Fix{Name: domain, Type: "TXT", Value: spfStrict(raw)}
		}
		out = append(out, c)
	default:
		code := "spf.all_neutral"
		if all.qual == '+' {
			code = "spf.all_pass"
		}
		c := ck("all", StatusFail, code, p("redirect", via))
		c.Hint = "spf.strict_all"
		if via == "" {
			c.Fix = &Fix{Name: domain, Type: "TXT", Value: spfStrict(raw)}
		}
		out = append(out, c)
	}

	// Lookup and void counts over the include tree.
	w.count(domain, rec, []string{domain})
	if len(w.records) > 0 {
		out[0].Records = clipRecords(append([]string{domain + ": " + raw}, w.records...))
	}
	lk := ck("lookups", StatusOK, "spf.lookups", p("count", strconv.Itoa(w.lookups), "limit", strconv.Itoa(spfMaxLookups)))
	switch {
	case w.loopAt != "":
		lk.Status, lk.Code, lk.Params = StatusFail, "spf.loop", p("domain", w.loopAt)
		lk.Hint = "spf.remove_loop"
	case len(w.missing) > 0:
		lk.Status, lk.Code, lk.Params = StatusFail, "spf.include_missing", p("domain", strings.Join(w.missing, ", "))
		lk.Hint = "spf.fix_include"
	case len(w.multi) > 0:
		lk.Status, lk.Code, lk.Params = StatusFail, "spf.include_multiple", p("domain", strings.Join(w.multi, ", "))
		lk.Hint = "spf.fix_include"
	case w.lookups > spfMaxLookups || w.truncated || errors.Is(w.dnsErr, errSPFBudget):
		lk.Status, lk.Code = StatusFail, "spf.lookups_exceeded"
		if w.truncated || errors.Is(w.dnsErr, errSPFBudget) {
			lk.Params["count"] = ">" + strconv.Itoa(spfMaxLookups)
		}
		lk.Hint = "spf.flatten"
	case w.dnsErr != nil:
		lk.Status, lk.Code, lk.Params = StatusUnknown, "dns.error", p("error", w.dnsErr.Error())
	}
	out = append(out, lk)
	vd := ck("void", StatusOK, "spf.void_none", nil)
	switch {
	case w.voids > spfMaxVoids:
		vd.Status, vd.Code = StatusFail, "spf.void_exceeded"
	case w.voids > 0:
		vd.Status, vd.Code = StatusWarn, "spf.void"
	}
	if w.voids > 0 {
		vd.Params = p("count", strconv.Itoa(w.voids), "names", strings.Join(w.voidOf, ", "), "limit", strconv.Itoa(spfMaxVoids))
		vd.Hint = "spf.remove_void"
	}
	out = append(out, vd)
	if w.hasPTR {
		c := ck("ptr", StatusWarn, "spf.ptr", nil)
		c.Hint = "spf.remove_ptr"
		out = append(out, c)
	}

	// The deployment's own sending addresses.
	var missing []netip.Addr
	for _, ip := range r.outbound {
		res := w.eval(domain, rec, ip, 0)
		c := Check{Family: FamilySPF, Name: "outbound", Target: domain + " " + ip.String(), Params: p("ip", ip.String(), "result", res)}
		switch res {
		case spfPass:
			c.Status, c.Code = StatusOK, "spf.ip_pass"
		case spfUnknown:
			c.Status, c.Code = StatusUnknown, "spf.ip_unknown"
		default:
			c.Status, c.Code, c.Hint = StatusFail, "spf.ip_not_authorized", "spf.add_ip"
			missing = append(missing, ip)
		}
		out = append(out, c)
	}
	if len(missing) > 0 {
		fix := &Fix{Name: domain, Type: "TXT", Value: spfWithIPs(raw, missing)}
		for i := range out {
			if out[i].Code == "spf.ip_not_authorized" {
				out[i].Fix = fix
			}
		}
	}
	return out
}
