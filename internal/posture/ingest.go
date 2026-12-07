package posture

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"scalemail/internal/posture/reports"
	"scalemail/internal/store"
)

// Report intake. The reports plugin parses report mail during the pipeline
// and hands the result here; storing happens on a separate goroutine so
// the message is not held up by the database. Reports never change a
// verdict: they are data about our own domains, written by whoever sent
// them.

// ReportMeta describes the mail that carried a report.
type ReportMeta struct {
	MessageID   string
	FromDomain  string // header From domain of the report mail
	DMARCResult string // auth.dmarc of the report mail
	ReceivedAt  time.Time
}

type queuedReport struct {
	found reports.Found
	meta  ReportMeta
}

// ReportAddresses are the configured report recipients (lower case).
func (s *Service) ReportAddresses() []string { return s.opts.Settings.Reports.Addresses }

// DeliverReports says whether report mail is delivered after parsing.
func (s *Service) DeliverReports() bool { return s.opts.Settings.DeliverReports() }

// ReportDomain returns the own domain a parsed report is about, or "" when
// it is about somebody else's domain (then it is not stored).
func (s *Service) ReportDomain(f reports.Found) string {
	switch {
	case f.DMARC != nil:
		if _, ok := s.isOwn(f.DMARC.Domain); ok {
			return f.DMARC.Domain
		}
	case f.TLS != nil:
		for _, p := range f.TLS.Policies {
			if _, ok := s.isOwn(p.Domain); ok {
				return p.Domain
			}
		}
	}
	return ""
}

// SubmitReport queues a parsed report for storage; false when the queue
// is full (the report is dropped and logged).
func (s *Service) SubmitReport(f reports.Found, meta ReportMeta) bool {
	select {
	case s.reportQ <- queuedReport{found: f, meta: meta}:
		return true
	default:
		s.log.Warn("posture: report queue full, report dropped", "message", meta.MessageID)
		return false
	}
}

func (s *Service) storeReports(ctx context.Context) {
	for {
		select {
		case <-ctx.Done():
			return
		case q := <-s.reportQ:
			if err := s.storeReport(ctx, q); err != nil && !errors.Is(err, store.ErrDuplicate) {
				s.log.Error("posture: storing report failed", "message", q.meta.MessageID, "error", err)
			}
		}
	}
}

// FlushReports stores what is queued (tests, shutdown).
func (s *Service) FlushReports(ctx context.Context) {
	for {
		select {
		case q := <-s.reportQ:
			_ = s.storeReport(ctx, q)
		default:
			return
		}
	}
}

func (s *Service) storeReport(ctx context.Context, q queuedReport) error {
	m := q.meta
	authed := m.DMARCResult == "pass"
	switch {
	case q.found.DMARC != nil:
		d := q.found.DMARC
		if _, ok := s.isOwn(d.Domain); !ok {
			return nil
		}
		rep := &store.DMARCReport{
			OrgName: d.OrgName, ReportID: d.ReportID, Email: d.Email, Domain: d.Domain, BeginAt: d.Begin, EndAt: d.End,
			PolicyP: d.P, PolicySP: d.SP, PolicyPct: d.Pct, ADKIM: d.ADKIM, ASPF: d.ASPF,
			MessageID: m.MessageID, MailFrom: m.FromDomain, DMARCResult: m.DMARCResult, Authenticated: authed,
			Records: len(d.Records), Truncated: d.Truncated, ReceivedAt: m.ReceivedAt,
		}
		recs := make([]store.DMARCRecord, 0, len(d.Records))
		for _, r := range d.Records {
			rep.Messages += r.Count
			if r.Pass() {
				rep.Pass += r.Count
			}
			var dk []string
			best := ""
			for _, a := range r.DKIMAuth {
				dk = append(dk, a.Domain+"/"+a.Selector+"="+a.Result)
				if a.Result == "pass" || best == "" {
					best = a.Result
				}
			}
			rec := store.DMARCRecord{
				SourceIP: r.SourceIP.String(), Count: r.Count, Disposition: r.Disposition, DKIMAligned: r.DKIM, SPFAligned: r.SPF,
				DKIMResult: best, DKIMDomains: clip(strings.Join(dk, ", "), 590), HeaderFrom: r.HeaderFrom, EnvelopeFrom: r.EnvelopeFrom, Reason: r.Reason,
			}
			if len(r.SPFAuth) > 0 {
				rec.SPFResult, rec.SPFDomain = r.SPFAuth[0].Result, r.SPFAuth[0].Domain
			}
			recs = append(recs, rec)
		}
		err := s.opts.Store.AddDMARCReport(ctx, rep, recs)
		if errors.Is(err, store.ErrDuplicate) {
			s.log.Info("posture: duplicate DMARC report ignored", "org", d.OrgName, "report_id", d.ReportID)
			return err
		}
		if err == nil {
			s.log.Info("posture: DMARC report stored", "org", d.OrgName, "report_id", d.ReportID, "domain", d.Domain,
				"records", len(recs), "messages", rep.Messages, "authenticated", authed, "message", m.MessageID)
		}
		return err
	case q.found.TLS != nil:
		t := q.found.TLS
		rep := &store.TLSReport{
			OrgName: t.OrgName, ReportID: t.ReportID, Contact: t.Contact, BeginAt: t.Begin, EndAt: t.End,
			MessageID: m.MessageID, MailFrom: m.FromDomain, DMARCResult: m.DMARCResult, Authenticated: authed,
			Truncated: t.Truncated, ReceivedAt: m.ReceivedAt,
		}
		var pols []store.TLSReportPolicy
		var fails []store.TLSReportFailure
		for _, pl := range t.Policies {
			if _, ok := s.isOwn(pl.Domain); !ok {
				continue
			}
			if rep.Domain == "" {
				rep.Domain = pl.Domain
			}
			idx := uint(len(pols))
			pols = append(pols, store.TLSReportPolicy{
				PolicyType: pl.Type, PolicyDomain: pl.Domain, MXHosts: clip(strings.Join(pl.MXHosts, ", "), 590),
				PolicyText: clip(strings.Join(pl.Strings, "\n"), 8192), Success: pl.Success, Failure: pl.Failure,
			})
			rep.Success += pl.Success
			rep.Failure += pl.Failure
			for _, f := range pl.Failures {
				fails = append(fails, store.TLSReportFailure{PolicyID: idx, ResultType: f.ResultType, SendingIP: f.SendingIP, ReceivingMX: f.ReceivingMX, ReceivingIP: f.ReceivingIP, Count: f.Count, Reason: f.Reason})
			}
		}
		if len(pols) == 0 {
			return nil
		}
		err := s.opts.Store.AddTLSReport(ctx, rep, pols, fails)
		if errors.Is(err, store.ErrDuplicate) {
			s.log.Info("posture: duplicate TLS report ignored", "org", t.OrgName, "report_id", t.ReportID)
			return err
		}
		if err == nil {
			s.log.Info("posture: TLS report stored", "org", t.OrgName, "report_id", t.ReportID, "domain", rep.Domain,
				"success", rep.Success, "failure", rep.Failure, "authenticated", authed, "message", m.MessageID)
		}
		return err
	}
	return nil
}

// ptrCache looks up reverse names of report source addresses lazily and
// keeps them for a day. The names come from DNS that whoever controls the
// address writes: they are shown as plain text and only if they look like
// host names.
type ptrCache struct {
	res      Resolver
	mu       sync.Mutex
	m        map[netip.Addr]ptrEntry
	inflight map[netip.Addr]bool
}

type ptrEntry struct {
	name string
	at   time.Time
}

const (
	ptrTTL     = 24 * time.Hour
	ptrMax     = 4096
	ptrBudget  = 1500 * time.Millisecond
	ptrPerCall = 30
)

func newPTRCache(res Resolver) *ptrCache {
	return &ptrCache{res: res, m: map[netip.Addr]ptrEntry{}, inflight: map[netip.Addr]bool{}}
}

func validHostname(h string) bool {
	if h == "" || len(h) > 253 {
		return false
	}
	for _, l := range strings.Split(h, ".") {
		if l == "" || len(l) > 63 {
			return false
		}
		for _, c := range l {
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// names returns cached names and looks up missing ones within a short
// budget; lookups that do not finish in time fill the cache for the next
// call.
func (c *ptrCache) names(ctx context.Context, ips []netip.Addr) map[netip.Addr]string {
	out := map[netip.Addr]string{}
	var todo []netip.Addr
	c.mu.Lock()
	for _, ip := range ips {
		if e, ok := c.m[ip]; ok && time.Since(e.at) < ptrTTL {
			out[ip] = e.name
		} else if !c.inflight[ip] && len(todo) < ptrPerCall {
			todo = append(todo, ip)
			c.inflight[ip] = true
		}
	}
	c.mu.Unlock()
	if len(todo) == 0 {
		return out
	}
	var wg sync.WaitGroup
	results := make(chan [2]any, len(todo))
	lctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	for _, ip := range todo {
		wg.Add(1)
		go func() {
			defer wg.Done()
			name := ""
			resp, err := c.res.Query(lctx, ReverseName(ip), TypePTR)
			if err == nil {
				for _, rr := range resp.Of(TypePTR) {
					if validHostname(rr.Host) {
						name = rr.Host
						break
					}
				}
			}
			c.mu.Lock()
			delete(c.inflight, ip)
			if err == nil {
				if len(c.m) >= ptrMax {
					for k := range c.m {
						delete(c.m, k)
						break
					}
				}
				c.m[ip] = ptrEntry{name: name, at: time.Now()}
			}
			c.mu.Unlock()
			results <- [2]any{ip, name}
		}()
	}
	go func() { wg.Wait(); cancel(); close(results) }()
	timer := time.NewTimer(ptrBudget)
	defer timer.Stop()
	for {
		select {
		case r, ok := <-results:
			if !ok {
				return out
			}
			out[r[0].(netip.Addr)] = r[1].(string)
		case <-timer.C:
			return out
		}
	}
}

// Report views for the API.

// SourceView is one sending address in the DMARC aggregate.
type SourceView struct {
	IP          string `json:"ip"`
	PTR         string `json:"ptr,omitempty"`
	Messages    int64  `json:"messages"`
	Pass        int64  `json:"pass"`
	Fail        int64  `json:"fail"`
	DKIMPass    int64  `json:"dkim_pass"`
	SPFPass     int64  `json:"spf_pass"`
	Reporters   int64  `json:"reporters"`
	HeaderFrom  string `json:"header_from,omitempty"`
	Disposition string `json:"disposition,omitempty"`
	Ours        bool   `json:"ours"`
}

// ReporterView aggregates the reports of one reporter.
type ReporterView struct {
	Org           string `json:"org"`
	Reports       int    `json:"reports"`
	Messages      int64  `json:"messages"`
	Pass          int64  `json:"pass"`
	Authenticated int    `json:"authenticated"`
}

// DMARCReportView is one report in a list.
type DMARCReportView struct {
	ID            string    `json:"id"`
	Org           string    `json:"org"`
	ReportID      string    `json:"report_id"`
	Begin         time.Time `json:"begin"`
	End           time.Time `json:"end"`
	Messages      int64     `json:"messages"`
	Pass          int64     `json:"pass"`
	Records       int       `json:"records"`
	Authenticated bool      `json:"authenticated"`
	DMARCResult   string    `json:"dmarc_result"`
	MailFrom      string    `json:"mail_from"`
	MessageID     string    `json:"message_id"`
	Policy        string    `json:"policy"`
	Truncated     bool      `json:"truncated"`
}

// SeriesPoint is one day of the pass/fail chart.
type SeriesPoint struct {
	Day  string `json:"day"`
	Pass int64  `json:"pass"`
	Fail int64  `json:"fail"`
}

// RecordView is one DMARC record.
type RecordView struct {
	ReportID      string    `json:"report_id,omitempty"`
	Org           string    `json:"org,omitempty"`
	ReportKey     string    `json:"report_key,omitempty"`
	Begin         time.Time `json:"begin,omitempty"`
	End           time.Time `json:"end,omitempty"`
	Authenticated bool      `json:"authenticated"`
	SourceIP      string    `json:"source_ip"`
	Count         int64     `json:"count"`
	Disposition   string    `json:"disposition"`
	DKIMAligned   string    `json:"dkim_aligned"`
	SPFAligned    string    `json:"spf_aligned"`
	DKIMResult    string    `json:"dkim_result"`
	SPFResult     string    `json:"spf_result"`
	DKIMDomains   string    `json:"dkim_domains"`
	SPFDomain     string    `json:"spf_domain"`
	HeaderFrom    string    `json:"header_from"`
	EnvelopeFrom  string    `json:"envelope_from"`
	Reason        string    `json:"reason,omitempty"`
}

// TLSFailureView is an aggregated TLS failure.
type TLSFailureView struct {
	ResultType  string `json:"result_type"`
	ReceivingMX string `json:"receiving_mx"`
	SendingIP   string `json:"sending_ip"`
	ReceivingIP string `json:"receiving_ip"`
	Count       int64  `json:"count"`
	Reporters   int64  `json:"reporters"`
}

// TLSReportView is one TLS report in a list.
type TLSReportView struct {
	ID            string    `json:"id"`
	Org           string    `json:"org"`
	ReportID      string    `json:"report_id"`
	Begin         time.Time `json:"begin"`
	End           time.Time `json:"end"`
	Success       int64     `json:"success"`
	Failure       int64     `json:"failure"`
	Authenticated bool      `json:"authenticated"`
	DMARCResult   string    `json:"dmarc_result"`
	MailFrom      string    `json:"mail_from"`
	MessageID     string    `json:"message_id"`
	Truncated     bool      `json:"truncated"`
}

// DMARCAgg is the DMARC part of the reports view.
type DMARCAgg struct {
	Reports       int               `json:"reports"`
	Messages      int64             `json:"messages"`
	Pass          int64             `json:"pass"`
	Fail          int64             `json:"fail"`
	Authenticated int               `json:"authenticated"`
	Series        []SeriesPoint     `json:"series"`
	Sources       []SourceView      `json:"sources"`
	Reporters     []ReporterView    `json:"reporters"`
	Dispositions  []CountView       `json:"dispositions"`
	List          []DMARCReportView `json:"list"`
	SourceRecords []RecordView      `json:"source_records,omitempty"`
}

// CountView is a label with a count.
type CountView struct {
	Label string `json:"label"`
	Count int64  `json:"count"`
}

// TLSAgg is the TLS-RPT part of the reports view.
type TLSAgg struct {
	Reports      int              `json:"reports"`
	Success      int64            `json:"success"`
	Failure      int64            `json:"failure"`
	FailureTypes []CountView      `json:"failure_types"`
	Failures     []TLSFailureView `json:"failures"`
	List         []TLSReportView  `json:"list"`
}

// ReportsView is GET /api/posture/{domain}/reports.
type ReportsView struct {
	Domain string    `json:"domain"`
	Since  time.Time `json:"since"`
	DMARC  DMARCAgg  `json:"dmarc"`
	TLS    TLSAgg    `json:"tls"`
}

const (
	maxReportList = 200
	maxSources    = 200
)

func policyString(r store.DMARCReport) string {
	s := "p=" + r.PolicyP
	if r.PolicySP != "" {
		s += " sp=" + r.PolicySP
	}
	if r.PolicyPct != 100 {
		s += " pct=" + strconv.Itoa(r.PolicyPct)
	}
	return s
}

// Reports aggregates what was reported about an own domain since t;
// source, when set, adds that address's records.
func (s *Service) Reports(ctx context.Context, domain string, since time.Time, source string) (*ReportsView, error) {
	own := false
	for _, d := range s.OwnDomains() {
		if d == domain {
			own = true
		}
	}
	if !own {
		return nil, ErrUnknown
	}
	out := &ReportsView{Domain: domain, Since: since.UTC()}
	dr, err := s.opts.Store.DMARCReports(ctx, domain, since, 5000)
	if err != nil {
		return nil, err
	}
	agg := &out.DMARC
	agg.Series, agg.Sources, agg.Reporters, agg.Dispositions, agg.List = []SeriesPoint{}, []SourceView{}, []ReporterView{}, []CountView{}, []DMARCReportView{}
	reporters := map[string]*ReporterView{}
	days := map[string]*SeriesPoint{}
	for _, r := range dr {
		agg.Reports++
		agg.Messages += r.Messages
		agg.Pass += r.Pass
		if r.Authenticated {
			agg.Authenticated++
		}
		rv := reporters[r.OrgName]
		if rv == nil {
			rv = &ReporterView{Org: r.OrgName}
			reporters[r.OrgName] = rv
		}
		rv.Reports++
		rv.Messages += r.Messages
		rv.Pass += r.Pass
		if r.Authenticated {
			rv.Authenticated++
		}
		day := r.BeginAt.UTC().Format(time.DateOnly)
		sp := days[day]
		if sp == nil {
			sp = &SeriesPoint{Day: day}
			days[day] = sp
		}
		sp.Pass += r.Pass
		sp.Fail += r.Messages - r.Pass
		if len(agg.List) < maxReportList {
			agg.List = append(agg.List, DMARCReportView{
				ID: "dmarc-" + strconv.FormatUint(uint64(r.ID), 10), Org: r.OrgName, ReportID: r.ReportID, Begin: r.BeginAt.UTC(), End: r.EndAt.UTC(),
				Messages: r.Messages, Pass: r.Pass, Records: r.Records, Authenticated: r.Authenticated, DMARCResult: r.DMARCResult,
				MailFrom: r.MailFrom, MessageID: r.MessageID, Policy: policyString(r), Truncated: r.Truncated,
			})
		}
	}
	agg.Fail = agg.Messages - agg.Pass
	for _, rv := range reporters {
		agg.Reporters = append(agg.Reporters, *rv)
	}
	slices.SortFunc(agg.Reporters, func(a, b ReporterView) int {
		if a.Messages != b.Messages {
			if a.Messages > b.Messages {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Org, b.Org)
	})
	for _, sp := range days {
		agg.Series = append(agg.Series, *sp)
	}
	slices.SortFunc(agg.Series, func(a, b SeriesPoint) int { return strings.Compare(a.Day, b.Day) })

	srcs, err := s.opts.Store.DMARCSources(ctx, domain, since, maxSources)
	if err != nil {
		return nil, err
	}
	var ips []netip.Addr
	for _, sr := range srcs {
		if ip, err := netip.ParseAddr(sr.SourceIP); err == nil {
			ips = append(ips, ip)
		}
	}
	names := s.ptr.names(ctx, ips)
	for _, sr := range srcs {
		ip, _ := netip.ParseAddr(sr.SourceIP)
		agg.Sources = append(agg.Sources, SourceView{
			IP: sr.SourceIP, PTR: names[ip], Messages: sr.Messages, Pass: sr.Pass, Fail: sr.Messages - sr.Pass,
			DKIMPass: sr.DKIMPass, SPFPass: sr.SPFPass, Reporters: sr.Reporters, HeaderFrom: sr.HeaderFrom,
			Disposition: sr.Disposition, Ours: slices.Contains(s.runner.outbound, ip.Unmap()),
		})
	}
	disp, err := s.opts.Store.DMARCDispositions(ctx, domain, since)
	if err != nil {
		return nil, err
	}
	for _, d := range disp {
		agg.Dispositions = append(agg.Dispositions, CountView{Label: d.Label, Count: d.Count})
	}
	if source != "" {
		recs, err := s.opts.Store.DMARCSourceRecords(ctx, domain, source, since, 500)
		if err != nil {
			return nil, err
		}
		agg.SourceRecords = []RecordView{}
		for _, r := range recs {
			rv := recordView(r.DMARCRecord)
			rv.ReportID, rv.Org, rv.ReportKey = "dmarc-"+strconv.FormatUint(uint64(r.ReportID), 10), r.OrgName, r.ReportKey
			rv.Begin, rv.End, rv.Authenticated = r.BeginAt.UTC(), r.EndAt.UTC(), r.Authenticated
			agg.SourceRecords = append(agg.SourceRecords, rv)
		}
	}

	tr, err := s.opts.Store.TLSReports(ctx, domain, since, 5000)
	if err != nil {
		return nil, err
	}
	ta := &out.TLS
	ta.FailureTypes, ta.Failures, ta.List = []CountView{}, []TLSFailureView{}, []TLSReportView{}
	for _, r := range tr {
		ta.Reports++
		ta.Success += r.Success
		ta.Failure += r.Failure
		if len(ta.List) < maxReportList {
			ta.List = append(ta.List, TLSReportView{
				ID: "tls-" + strconv.FormatUint(uint64(r.ID), 10), Org: r.OrgName, ReportID: r.ReportID, Begin: r.BeginAt.UTC(), End: r.EndAt.UTC(),
				Success: r.Success, Failure: r.Failure, Authenticated: r.Authenticated, DMARCResult: r.DMARCResult,
				MailFrom: r.MailFrom, MessageID: r.MessageID, Truncated: r.Truncated,
			})
		}
	}
	fails, err := s.opts.Store.TLSFailures(ctx, domain, since, 200)
	if err != nil {
		return nil, err
	}
	types := map[string]int64{}
	for _, f := range fails {
		ta.Failures = append(ta.Failures, TLSFailureView{ResultType: f.ResultType, ReceivingMX: f.ReceivingMX, SendingIP: f.SendingIP, ReceivingIP: f.ReceivingIP, Count: f.Count, Reporters: f.Reporters})
		types[f.ResultType] += f.Count
	}
	for k, v := range types {
		ta.FailureTypes = append(ta.FailureTypes, CountView{Label: k, Count: v})
	}
	slices.SortFunc(ta.FailureTypes, func(a, b CountView) int {
		if a.Count != b.Count {
			if a.Count > b.Count {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Label, b.Label)
	})
	return out, nil
}

func recordView(r store.DMARCRecord) RecordView {
	return RecordView{
		SourceIP: r.SourceIP, Count: r.Count, Disposition: r.Disposition, DKIMAligned: r.DKIMAligned, SPFAligned: r.SPFAligned,
		DKIMResult: r.DKIMResult, SPFResult: r.SPFResult, DKIMDomains: r.DKIMDomains, SPFDomain: r.SPFDomain,
		HeaderFrom: r.HeaderFrom, EnvelopeFrom: r.EnvelopeFrom, Reason: r.Reason,
	}
}

// ReportDetail is GET /api/posture/{domain}/reports/{id}.
type ReportDetail struct {
	Kind     string           `json:"kind"` // dmarc or tls
	DMARC    *DMARCReportView `json:"dmarc,omitempty"`
	Email    string           `json:"email,omitempty"`
	Records  []RecordView     `json:"records,omitempty"`
	TLS      *TLSReportView   `json:"tls,omitempty"`
	Contact  string           `json:"contact,omitempty"`
	Policies []TLSPolicyView  `json:"policies,omitempty"`
	Failures []TLSFailureView `json:"failures,omitempty"`
}

// TLSPolicyView is a policy section of a TLS report.
type TLSPolicyView struct {
	Type    string `json:"type"`
	Domain  string `json:"domain"`
	MXHosts string `json:"mx_hosts"`
	Policy  string `json:"policy"`
	Success int64  `json:"success"`
	Failure int64  `json:"failure"`
}

// ErrNoReport is returned for an unknown report ID.
var ErrNoReport = errors.New("no such report")

// Report returns one report with its records.
func (s *Service) Report(ctx context.Context, domain, id string) (*ReportDetail, error) {
	kind, num, ok := strings.Cut(id, "-")
	n, err := strconv.ParseUint(num, 10, 32)
	if !ok || err != nil || n == 0 {
		return nil, ErrNoReport
	}
	switch kind {
	case "dmarc":
		r, recs, err := s.opts.Store.GetDMARCReport(ctx, uint(n), 5000)
		if errors.Is(err, store.ErrNotFound) || (err == nil && r.Domain != domain) {
			return nil, ErrNoReport
		}
		if err != nil {
			return nil, err
		}
		out := &ReportDetail{Kind: "dmarc", Email: r.Email, Records: []RecordView{}, DMARC: &DMARCReportView{
			ID: id, Org: r.OrgName, ReportID: r.ReportID, Begin: r.BeginAt.UTC(), End: r.EndAt.UTC(), Messages: r.Messages, Pass: r.Pass,
			Records: r.Records, Authenticated: r.Authenticated, DMARCResult: r.DMARCResult, MailFrom: r.MailFrom, MessageID: r.MessageID,
			Policy: policyString(*r), Truncated: r.Truncated,
		}}
		for _, rec := range recs {
			out.Records = append(out.Records, recordView(rec))
		}
		return out, nil
	case "tls":
		r, pols, fails, err := s.opts.Store.GetTLSReport(ctx, uint(n), 5000)
		if errors.Is(err, store.ErrNotFound) || (err == nil && r.Domain != domain) {
			return nil, ErrNoReport
		}
		if err != nil {
			return nil, err
		}
		out := &ReportDetail{Kind: "tls", Contact: r.Contact, Policies: []TLSPolicyView{}, Failures: []TLSFailureView{}, TLS: &TLSReportView{
			ID: id, Org: r.OrgName, ReportID: r.ReportID, Begin: r.BeginAt.UTC(), End: r.EndAt.UTC(), Success: r.Success, Failure: r.Failure,
			Authenticated: r.Authenticated, DMARCResult: r.DMARCResult, MailFrom: r.MailFrom, MessageID: r.MessageID, Truncated: r.Truncated,
		}}
		for _, pl := range pols {
			out.Policies = append(out.Policies, TLSPolicyView{Type: pl.PolicyType, Domain: pl.PolicyDomain, MXHosts: pl.MXHosts, Policy: pl.PolicyText, Success: pl.Success, Failure: pl.Failure})
		}
		for _, f := range fails {
			out.Failures = append(out.Failures, TLSFailureView{ResultType: f.ResultType, ReceivingMX: f.ReceivingMX, SendingIP: f.SendingIP, ReceivingIP: f.ReceivingIP, Count: f.Count})
		}
		return out, nil
	}
	return nil, ErrNoReport
}
