package posture

import (
	"context"
	"net/mail"
	"net/url"
	"strconv"
	"strings"
)

// DMARC (RFC 7489): one record, a policy that does more than monitor,
// pct 100, aggregate reports requested, and external report addresses
// authorised by their domain.

const maxRUA = 5 // rua targets checked for external authorisation

// DMARCRecord is a parsed DMARC record.
type DMARCRecord struct {
	P, SP, ADKIM, ASPF string
	Pct                int
	RUA, RUF           []string
}

func parseDMARC(raw string) (*DMARCRecord, string) {
	tags, err := parseTags(raw)
	if err != nil {
		return nil, err.Error()
	}
	if tags["v"] != "DMARC1" {
		return nil, "the first tag must be v=DMARC1"
	}
	d := &DMARCRecord{P: strings.ToLower(tags["p"]), SP: strings.ToLower(tags["sp"]), ADKIM: "r", ASPF: "r", Pct: 100}
	switch d.P {
	case "none", "quarantine", "reject":
	case "":
		return nil, "no p= tag"
	default:
		return nil, "p=" + clip(d.P, 32) + " is not none, quarantine or reject"
	}
	switch d.SP {
	case "", "none", "quarantine", "reject":
	default:
		return nil, "sp=" + clip(d.SP, 32) + " is not none, quarantine or reject"
	}
	for _, a := range []struct {
		tag string
		dst *string
	}{{"adkim", &d.ADKIM}, {"aspf", &d.ASPF}} {
		if v, ok := tags[a.tag]; ok {
			v = strings.ToLower(v)
			if v != "r" && v != "s" {
				return nil, a.tag + "=" + clip(v, 32) + " is not r or s"
			}
			*a.dst = v
		}
	}
	if v, ok := tags["pct"]; ok {
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 || n > 100 {
			return nil, "pct=" + clip(v, 32) + " is not 0 to 100"
		}
		d.Pct = n
	}
	split := func(v string) []string {
		var out []string
		for _, u := range strings.Split(v, ",") {
			if u = strings.TrimSpace(u); u != "" {
				out = append(out, u)
			}
		}
		return out
	}
	d.RUA, d.RUF = split(tags["rua"]), split(tags["ruf"])
	return d, ""
}

// mailtoDomain returns the domain of a mailto: report URI ("" if it is not one).
func mailtoDomain(uri string) (string, string) {
	if !strings.HasPrefix(strings.ToLower(uri), "mailto:") {
		return "", ""
	}
	u, err := url.Parse(uri)
	if err != nil {
		return "", ""
	}
	addr := u.Opaque
	if i := strings.IndexByte(addr, '!'); i >= 0 { // size limit suffix
		addr = addr[:i]
	}
	addr, _ = url.PathUnescape(addr)
	a, err := mail.ParseAddress(addr)
	if err != nil {
		return "", ""
	}
	at := strings.LastIndexByte(a.Address, '@')
	return strings.ToLower(a.Address), strings.ToLower(strings.TrimSuffix(a.Address[at+1:], "."))
}

// sameOrg is a loose organisational-domain test without the public suffix
// list: equal, or one is a subdomain of the other.
func sameOrg(a, b string) bool {
	return a == b || strings.HasSuffix(a, "."+b) || strings.HasSuffix(b, "."+a)
}

func (r *runner) checkDMARC(ctx context.Context, domain string) []Check {
	name := "_dmarc." + domain
	ck := func(n string, st Status, code string, params map[string]string) Check {
		return Check{Family: FamilyDMARC, Name: n, Target: domain, Status: st, Code: code, Params: params}
	}
	suggestRUA := ""
	if len(r.reportAddrs) > 0 {
		suggestRUA = "; rua=mailto:" + r.reportAddrs[0]
	}
	resp, err := r.res.Query(ctx, name, TypeTXT)
	if err != nil {
		return []Check{ck("record", StatusUnknown, "dns.error", p("error", err.Error()))}
	}
	var recs, all []string
	for _, rr := range resp.Of(TypeTXT) {
		all = append(all, rr.Text)
		if strings.HasPrefix(strings.TrimSpace(rr.Text), "v=DMARC1") {
			recs = append(recs, rr.Text)
		}
	}
	switch len(recs) {
	case 0:
		c := ck("record", StatusFail, "dmarc.missing", nil)
		c.Hint, c.Records = "dmarc.publish", clipRecords(all)
		c.Fix = &Fix{Name: name, Type: "TXT", Value: "v=DMARC1; p=quarantine" + suggestRUA}
		return []Check{c}
	case 1:
	default:
		c := ck("record", StatusFail, "dmarc.multiple", p("count", strconv.Itoa(len(recs))))
		c.Hint, c.Records = "dmarc.keep_one", clipRecords(recs)
		return []Check{c}
	}
	raw := recs[0]
	d, perr := parseDMARC(raw)
	if d == nil {
		c := ck("record", StatusFail, "dmarc.syntax", p("error", perr))
		c.Hint, c.Records = "dmarc.publish", clipRecords([]string{raw})
		c.Fix = &Fix{Name: name, Type: "TXT", Value: "v=DMARC1; p=quarantine" + suggestRUA}
		return []Check{c}
	}
	sp := d.SP
	if sp == "" {
		sp = d.P
	}
	rc := ck("record", StatusOK, "dmarc.present", p("p", d.P, "sp", sp, "adkim", d.ADKIM, "aspf", d.ASPF, "pct", strconv.Itoa(d.Pct)))
	rc.Records = clipRecords([]string{raw})
	out := []Check{rc}

	pol := ck("policy", StatusOK, "dmarc.policy_"+d.P, p("p", d.P))
	if d.P == "none" {
		pol.Status, pol.Hint = StatusWarn, "dmarc.enforce"
		pol.Fix = &Fix{Name: name, Type: "TXT", Value: replaceTag(raw, "p", "quarantine")}
	}
	out = append(out, pol)
	spc := ck("subdomains", StatusOK, "dmarc.sp_"+sp, p("sp", sp, "p", d.P))
	if sp == "none" && d.P != "none" {
		spc.Status, spc.Hint = StatusWarn, "dmarc.enforce_sp"
		spc.Fix = &Fix{Name: name, Type: "TXT", Value: replaceTag(raw, "sp", d.P)}
	}
	out = append(out, spc)
	pct := ck("pct", StatusOK, "dmarc.pct_full", p("pct", strconv.Itoa(d.Pct)))
	if d.Pct < 100 {
		pct.Status, pct.Code, pct.Hint = StatusWarn, "dmarc.pct_partial", "dmarc.pct_100"
		pct.Fix = &Fix{Name: name, Type: "TXT", Value: replaceTag(raw, "pct", "100")}
	}
	out = append(out, pct)
	out = append(out, ck("alignment", StatusInfo, "dmarc.alignment", p("adkim", d.ADKIM, "aspf", d.ASPF)))

	rua := ck("rua", StatusOK, "dmarc.rua", p("rua", strings.Join(d.RUA, ", ")))
	if len(d.RUA) == 0 {
		rua.Status, rua.Code, rua.Hint = StatusWarn, "dmarc.rua_missing", "dmarc.add_rua"
		if suggestRUA != "" {
			rua.Fix = &Fix{Name: name, Type: "TXT", Value: strings.TrimSuffix(strings.TrimSpace(raw), ";") + suggestRUA}
		}
	}
	out = append(out, rua)
	for i, u := range d.RUA {
		if i == maxRUA {
			break
		}
		addr, rd := mailtoDomain(u)
		if rd == "" {
			if !strings.HasPrefix(strings.ToLower(u), "mailto:") {
				c := ck("rua_uri", StatusWarn, "dmarc.rua_bad", p("uri", u))
				c.Target = domain + " " + clip(u, 128)
				out = append(out, c)
			}
			continue
		}
		if sameOrg(rd, domain) {
			continue
		}
		auth := domain + "._report._dmarc." + rd
		c := ck("rua_auth", StatusOK, "dmarc.rua_authorized", p("address", addr, "domain", rd, "name", auth))
		c.Target = domain + " " + rd
		ar, err := r.res.Query(ctx, auth, TypeTXT)
		switch {
		case err != nil:
			c.Status, c.Code, c.Params["error"] = StatusUnknown, "dns.error", err.Error()
		default:
			ok := false
			var seen []string
			for _, rr := range ar.Of(TypeTXT) {
				seen = append(seen, rr.Text)
				if strings.HasPrefix(strings.TrimSpace(rr.Text), "v=DMARC1") {
					ok = true
				}
			}
			c.Records = clipRecords(seen)
			if !ok {
				c.Status, c.Code, c.Hint = StatusWarn, "dmarc.rua_unauthorized", "dmarc.authorize_rua"
				c.Fix = &Fix{Name: auth, Type: "TXT", Value: "v=DMARC1"}
			}
		}
		out = append(out, c)
	}
	return out
}

// replaceTag sets tag=value in a tag list record, appending it if absent.
func replaceTag(raw, tag, value string) string {
	parts := strings.Split(strings.TrimSpace(raw), ";")
	found := false
	var out []string
	for _, part := range parts {
		t := strings.TrimSpace(part)
		if t == "" {
			continue
		}
		k, _, _ := strings.Cut(t, "=")
		if strings.TrimSpace(k) == tag {
			t = tag + "=" + value
			found = true
		}
		out = append(out, t)
	}
	if !found {
		// After p= keeps the record readable; v= must stay first.
		pos := len(out)
		for i, t := range out {
			if strings.HasPrefix(t, "p=") {
				pos = i + 1
			}
		}
		out = append(out[:pos], append([]string{tag + "=" + value}, out[pos:]...)...)
	}
	return strings.Join(out, "; ")
}
