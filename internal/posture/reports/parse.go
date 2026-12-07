package reports

import (
	"bytes"
	"encoding/json"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// String length limits. Longer values are cut.
const (
	maxName   = 256
	maxDomain = 253
	maxShort  = 64
	maxText   = 1024
	// maxPolicies bounds TLS report policy sections.
	maxPolicies = 100
	maxRows     = 64 // auth results per DMARC record
)

// DMARC is a parsed aggregate report.
type DMARC struct {
	OrgName, Email, ReportID string
	Begin, End               time.Time
	Domain                   string // policy_published domain, lower case
	P, SP, ADKIM, ASPF       string
	Pct                      int
	Records                  []DMARCRow
	Skipped                  int  // records dropped as malformed
	Truncated                bool // more records than the limit
}

// DMARCRow is one record.
type DMARCRow struct {
	SourceIP                 netip.Addr
	Count                    int64
	Disposition, DKIM, SPF   string // policy_evaluated: what the receiver did, aligned results
	Reason                   string
	HeaderFrom, EnvelopeFrom string
	DKIMAuth                 []AuthResult
	SPFAuth                  []AuthResult
}

// AuthResult is a dkim or spf element of auth_results.
type AuthResult struct {
	Domain, Selector, Scope, Result string
}

// Pass says whether DMARC passed: aligned SPF or aligned DKIM.
func (r DMARCRow) Pass() bool { return r.DKIM == "pass" || r.SPF == "pass" }

// clean removes control characters, makes the string valid UTF-8, trims
// it and cuts it to n bytes. Reporter-written strings are shown in the
// console as plain text; this keeps them on one line and bounded.
func clean(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || r == ' ' || r == ' ' || unicode.Is(unicode.Bidi_Control, r) {
			return ' '
		}
		return r
	}, s)
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > n {
		cut := n
		for cut > 0 && (s[cut]&0xC0) == 0x80 {
			cut--
		}
		s = s[:cut]
	}
	return s
}

// cleanDomain keeps a domain-shaped token: letters, digits, dots, hyphens,
// underscores; lower case; no trailing dot.
func cleanDomain(s string) string {
	s = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s), "."))
	if len(s) > maxDomain {
		return ""
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '.' || c == '-' || c == '_') {
			return ""
		}
	}
	return s
}

func cleanWord(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if len(s) > maxShort {
		return ""
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
			return ""
		}
	}
	return s
}

// XML element shapes (RFC 7489 appendix C). Only what is stored.
type xmlMetadata struct {
	OrgName   string `xml:"org_name"`
	Email     string `xml:"email"`
	ReportID  string `xml:"report_id"`
	DateRange struct {
		Begin string `xml:"begin"`
		End   string `xml:"end"`
	} `xml:"date_range"`
}

type xmlPolicy struct {
	Domain string `xml:"domain"`
	ADKIM  string `xml:"adkim"`
	ASPF   string `xml:"aspf"`
	P      string `xml:"p"`
	SP     string `xml:"sp"`
	Pct    string `xml:"pct"`
}

type xmlRecord struct {
	Row struct {
		SourceIP        string `xml:"source_ip"`
		Count           string `xml:"count"`
		PolicyEvaluated struct {
			Disposition string `xml:"disposition"`
			DKIM        string `xml:"dkim"`
			SPF         string `xml:"spf"`
			Reason      []struct {
				Type    string `xml:"type"`
				Comment string `xml:"comment"`
			} `xml:"reason"`
		} `xml:"policy_evaluated"`
	} `xml:"row"`
	Identifiers struct {
		HeaderFrom   string `xml:"header_from"`
		EnvelopeFrom string `xml:"envelope_from"`
	} `xml:"identifiers"`
	AuthResults struct {
		DKIM []struct {
			Domain   string `xml:"domain"`
			Selector string `xml:"selector"`
			Result   string `xml:"result"`
		} `xml:"dkim"`
		SPF []struct {
			Domain string `xml:"domain"`
			Scope  string `xml:"scope"`
			Result string `xml:"result"`
		} `xml:"spf"`
	} `xml:"auth_results"`
}

func unixTime(s string) (time.Time, bool) {
	n, err := strconv.ParseInt(strings.TrimSpace(s), 10, 64)
	if err != nil || n < 0 || n > 1<<40 {
		return time.Time{}, false
	}
	return time.Unix(n, 0).UTC(), true
}

// ParseDMARC decodes an aggregate report as a stream: records are decoded
// one at a time, so memory stays bounded by the record limit.
func ParseDMARC(r io.Reader, lim Limits) (*DMARC, error) {
	lim = lim.withDefaults()
	dec := xml.NewDecoder(r)
	dec.Strict = true
	// Only the predefined entities; a DTD is refused below.
	dec.Entity = nil
	dec.CharsetReader = func(label string, in io.Reader) (io.Reader, error) {
		switch strings.ToLower(label) {
		case "utf-8", "utf8", "us-ascii", "ascii":
			return in, nil
		}
		return nil, fmt.Errorf("charset %q not accepted", clean(label, 32))
	}
	rep := &DMARC{Pct: 100}
	var sawRoot, sawMeta, sawPolicy bool
	depth := 0
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
		}
		switch t := tok.(type) {
		case xml.Directive:
			return nil, fmt.Errorf("%w: document type declarations are not accepted", ErrMalformed)
		case xml.StartElement:
			depth++
			if depth == 1 {
				if t.Name.Local != "feedback" {
					return nil, fmt.Errorf("%w: root element is %q, not feedback", ErrMalformed, clean(t.Name.Local, 32))
				}
				sawRoot = true
				continue
			}
			if depth != 2 {
				if err := dec.Skip(); err != nil {
					return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
				}
				depth--
				continue
			}
			switch t.Name.Local {
			case "report_metadata":
				var m xmlMetadata
				if err := dec.DecodeElement(&m, &t); err != nil {
					return nil, fmt.Errorf("%w: report_metadata: %v", ErrMalformed, err)
				}
				rep.OrgName, rep.Email, rep.ReportID = clean(m.OrgName, maxName), clean(m.Email, maxName), clean(m.ReportID, maxName)
				b, ok1 := unixTime(m.DateRange.Begin)
				e, ok2 := unixTime(m.DateRange.End)
				if !ok1 || !ok2 || e.Before(b) {
					return nil, fmt.Errorf("%w: bad date_range", ErrMalformed)
				}
				rep.Begin, rep.End = b, e
				sawMeta = true
			case "policy_published":
				var pp xmlPolicy
				if err := dec.DecodeElement(&pp, &t); err != nil {
					return nil, fmt.Errorf("%w: policy_published: %v", ErrMalformed, err)
				}
				rep.Domain = cleanDomain(pp.Domain)
				rep.P, rep.SP = cleanWord(pp.P), cleanWord(pp.SP)
				rep.ADKIM, rep.ASPF = cleanWord(pp.ADKIM), cleanWord(pp.ASPF)
				if n, err := strconv.Atoi(strings.TrimSpace(pp.Pct)); err == nil && n >= 0 && n <= 100 {
					rep.Pct = n
				}
				sawPolicy = true
			case "record":
				if len(rep.Records) >= lim.MaxRecords {
					rep.Truncated = true
					if err := dec.Skip(); err != nil {
						return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
					}
					depth--
					continue
				}
				var x xmlRecord
				if err := dec.DecodeElement(&x, &t); err != nil {
					return nil, fmt.Errorf("%w: record: %v", ErrMalformed, err)
				}
				if row, ok := toRow(x); ok {
					rep.Records = append(rep.Records, row)
				} else {
					rep.Skipped++
				}
			default:
				if err := dec.Skip(); err != nil {
					return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
				}
			}
			depth-- // DecodeElement and Skip consume the end element
		case xml.EndElement:
			depth--
		}
	}
	if !sawRoot || !sawMeta || !sawPolicy {
		return nil, fmt.Errorf("%w: report_metadata or policy_published missing", ErrMalformed)
	}
	if rep.OrgName == "" || rep.ReportID == "" || rep.Domain == "" {
		return nil, fmt.Errorf("%w: org_name, report_id or domain empty", ErrMalformed)
	}
	return rep, nil
}

func toRow(x xmlRecord) (DMARCRow, bool) {
	ip, err := netip.ParseAddr(strings.TrimSpace(x.Row.SourceIP))
	if err != nil {
		return DMARCRow{}, false
	}
	n, err := strconv.ParseInt(strings.TrimSpace(x.Row.Count), 10, 64)
	if err != nil || n < 0 {
		return DMARCRow{}, false
	}
	n = min(n, 1_000_000_000)
	pe := x.Row.PolicyEvaluated
	row := DMARCRow{
		SourceIP: ip.Unmap().WithZone(""), Count: n,
		Disposition: cleanWord(pe.Disposition), DKIM: cleanWord(pe.DKIM), SPF: cleanWord(pe.SPF),
		HeaderFrom: cleanDomain(x.Identifiers.HeaderFrom), EnvelopeFrom: cleanDomain(x.Identifiers.EnvelopeFrom),
	}
	if len(pe.Reason) > 0 {
		row.Reason = clean(pe.Reason[0].Type, maxShort)
	}
	for i, d := range x.AuthResults.DKIM {
		if i == maxRows {
			break
		}
		row.DKIMAuth = append(row.DKIMAuth, AuthResult{Domain: cleanDomain(d.Domain), Selector: clean(d.Selector, maxShort), Result: cleanWord(d.Result)})
	}
	for i, s := range x.AuthResults.SPF {
		if i == maxRows {
			break
		}
		row.SPFAuth = append(row.SPFAuth, AuthResult{Domain: cleanDomain(s.Domain), Scope: cleanWord(s.Scope), Result: cleanWord(s.Result)})
	}
	return row, true
}

// TLS is a parsed SMTP TLS report.
type TLS struct {
	OrgName, ReportID, Contact string
	Begin, End                 time.Time
	Policies                   []TLSPolicy
	Truncated                  bool
}

// TLSPolicy is one policy section.
type TLSPolicy struct {
	Type, Domain     string
	MXHosts, Strings []string
	Success, Failure int64
	Failures         []TLSFailure
}

// TLSFailure is one failure detail.
type TLSFailure struct {
	ResultType, SendingIP, ReceivingMX, ReceivingIP, Reason string
	Count                                                   int64
}

type jsonTLS struct {
	OrgName   string `json:"organization-name"`
	DateRange struct {
		Start string `json:"start-datetime"`
		End   string `json:"end-datetime"`
	} `json:"date-range"`
	Contact  string `json:"contact-info"`
	ReportID string `json:"report-id"`
	Policies []struct {
		Policy struct {
			Type    string   `json:"policy-type"`
			Strings []string `json:"policy-string"`
			Domain  string   `json:"policy-domain"`
			MXHost  []string `json:"mx-host"`
		} `json:"policy"`
		Summary struct {
			Success int64 `json:"total-successful-session-count"`
			Failure int64 `json:"total-failure-session-count"`
		} `json:"summary"`
		Failures []struct {
			ResultType  string `json:"result-type"`
			SendingIP   string `json:"sending-mta-ip"`
			ReceivingMX string `json:"receiving-mx-hostname"`
			ReceivingIP string `json:"receiving-ip"`
			Count       int64  `json:"failed-session-count"`
			Reason      string `json:"failure-reason-code"`
		} `json:"failure-details"`
	} `json:"policies"`
}

func ipString(s string) string {
	ip, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return ""
	}
	return ip.Unmap().WithZone("").String()
}

func clampCount(n int64) int64 { return max(0, min(n, 1_000_000_000)) }

// ParseTLS decodes a TLS report. The document is already bounded by the
// decompression limit; counts of policies and failures are bounded here.
func ParseTLS(doc []byte, lim Limits) (*TLS, error) {
	lim = lim.withDefaults()
	if int64(len(doc)) > lim.MaxReportBytes {
		return nil, ErrTooLarge
	}
	var j jsonTLS
	dec := json.NewDecoder(bytes.NewReader(doc))
	if err := dec.Decode(&j); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrMalformed, err)
	}
	b, err1 := time.Parse(time.RFC3339, strings.TrimSpace(j.DateRange.Start))
	e, err2 := time.Parse(time.RFC3339, strings.TrimSpace(j.DateRange.End))
	if err1 != nil || err2 != nil || e.Before(b) {
		return nil, fmt.Errorf("%w: bad date-range", ErrMalformed)
	}
	t := &TLS{OrgName: clean(j.OrgName, maxName), ReportID: clean(j.ReportID, maxName), Contact: clean(j.Contact, maxName), Begin: b.UTC(), End: e.UTC()}
	if t.OrgName == "" || t.ReportID == "" {
		return nil, fmt.Errorf("%w: organization-name or report-id empty", ErrMalformed)
	}
	rows := 0
	for i, pj := range j.Policies {
		if i == maxPolicies {
			t.Truncated = true
			break
		}
		pol := TLSPolicy{
			Type: cleanWord(pj.Policy.Type), Domain: cleanDomain(pj.Policy.Domain),
			Success: clampCount(pj.Summary.Success), Failure: clampCount(pj.Summary.Failure),
		}
		for k, s := range pj.Policy.Strings {
			if k == 32 {
				break
			}
			pol.Strings = append(pol.Strings, clean(s, maxShort*4))
		}
		for k, s := range pj.Policy.MXHost {
			if k == 16 {
				break
			}
			if h := cleanDomain(strings.TrimPrefix(s, "*.")); h != "" {
				if strings.HasPrefix(s, "*.") {
					h = "*." + h
				}
				pol.MXHosts = append(pol.MXHosts, h)
			}
		}
		for _, f := range pj.Failures {
			if rows >= lim.MaxRecords {
				t.Truncated = true
				break
			}
			rows++
			pol.Failures = append(pol.Failures, TLSFailure{
				ResultType: cleanWord(f.ResultType), SendingIP: ipString(f.SendingIP), ReceivingMX: cleanDomain(f.ReceivingMX),
				ReceivingIP: ipString(f.ReceivingIP), Count: clampCount(f.Count), Reason: clean(f.Reason, maxText/4),
			})
		}
		if pol.Domain == "" {
			continue
		}
		t.Policies = append(t.Policies, pol)
	}
	if len(t.Policies) == 0 {
		return nil, fmt.Errorf("%w: no policy with a domain", ErrMalformed)
	}
	return t, nil
}
