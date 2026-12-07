package posture

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"net/netip"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"scalemail/internal/config"
	"scalemail/internal/store"
)

// Store is the part of the database the service uses; *store.DB.
type Store interface {
	PostureChecks(ctx context.Context, domain string) ([]store.PostureCheck, error)
	SavePostureRun(ctx context.Context, run *store.PostureRun, checks []store.PostureCheck) ([]store.PostureChange, error)
	PostureChanges(ctx context.Context, domain string, since time.Time, limit int) ([]store.PostureChange, error)
	LastPostureRuns(ctx context.Context) (map[string]store.PostureRun, error)
	PostureRuns(ctx context.Context, domain string, since time.Time, limit int) ([]store.PostureRun, error)

	AddDMARCReport(ctx context.Context, r *store.DMARCReport, recs []store.DMARCRecord) error
	AddTLSReport(ctx context.Context, r *store.TLSReport, pols []store.TLSReportPolicy, fails []store.TLSReportFailure) error
	DMARCReports(ctx context.Context, domain string, since time.Time, limit int) ([]store.DMARCReport, error)
	DMARCSources(ctx context.Context, domain string, since time.Time, limit int) ([]store.DMARCSource, error)
	DMARCDispositions(ctx context.Context, domain string, since time.Time) ([]store.Counted, error)
	DMARCSourceRecords(ctx context.Context, domain, ip string, since time.Time, limit int) ([]store.DMARCSourceRecord, error)
	GetDMARCReport(ctx context.Context, id uint, limit int) (*store.DMARCReport, []store.DMARCRecord, error)
	TLSReports(ctx context.Context, domain string, since time.Time, limit int) ([]store.TLSReport, error)
	TLSFailures(ctx context.Context, domain string, since time.Time, limit int) ([]store.TLSFailureAgg, error)
	GetTLSReport(ctx context.Context, id uint, limit int) (*store.TLSReport, []store.TLSReportPolicy, []store.TLSReportFailure, error)
}

// Options configure the service.
type Options struct {
	Settings     config.Posture
	LocalDomains []string
	// Domains returns the company context's own domains (may be nil).
	Domains  func() []string
	Store    Store
	DKIM     []DKIMKey
	Resolver Resolver // nil: a client for Settings.Resolver
	Logger   *slog.Logger
	// ManualEvery is the least time between manual runs; default 15s.
	ManualEvery time.Duration
}

// Errors of CheckNow.
var (
	ErrRateLimited = errors.New("a check was started moments ago")
	ErrBusy        = errors.New("a check is already running")
	ErrUnknown     = errors.New("not an own domain")
)

// maxDomains bounds the domains checked in one run.
const maxDomains = 20

// Service runs the checks on a schedule and on demand, stores the results
// and answers the API.
type Service struct {
	opts   Options
	log    *slog.Logger
	runner *runner

	runMu sync.Mutex // held for the duration of a run: never concurrent

	mu         sync.Mutex
	running    bool
	lastStart  time.Time
	lastEnd    time.Time
	nextRun    time.Time
	lastManual time.Time

	ptr *ptrCache

	reportQ chan queuedReport
}

// New builds the service; it does not start anything.
func New(opts Options) (*Service, error) {
	if opts.Logger == nil {
		opts.Logger = slog.Default()
	}
	if opts.ManualEvery <= 0 {
		opts.ManualEvery = 15 * time.Second
	}
	st := opts.Settings
	if st.Interval <= 0 {
		st.Interval = config.DefaultPostureInterval
	}
	if st.DomainTimeout <= 0 {
		st.DomainTimeout = config.DefaultPostureDomainTimeout
	}
	opts.Settings = st
	g, err := NewGuard(st.AllowPrivateCIDRs)
	if err != nil {
		return nil, fmt.Errorf("posture: %w", err)
	}
	if len(st.AllowPrivateCIDRs) > 0 {
		opts.Logger.Warn("posture: connections to private ranges allowed (lab setting)", "cidrs", st.AllowPrivateCIDRs)
	}
	roots, err := x509.SystemCertPool()
	if err != nil || roots == nil {
		roots = x509.NewCertPool()
	}
	if st.ExtraCAFile != "" {
		pem, err := os.ReadFile(st.ExtraCAFile)
		if err != nil {
			return nil, fmt.Errorf("posture: extra_ca_file: %w", err)
		}
		if !roots.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("posture: extra_ca_file %s holds no certificate", st.ExtraCAFile)
		}
	}
	res := opts.Resolver
	if res == nil {
		res = NewClient(st.Resolver)
	}
	var outbound []netip.Addr
	for _, s := range st.OutboundIPs {
		if a, err := netip.ParseAddr(s); err == nil {
			outbound = append(outbound, a.Unmap())
		}
	}
	ehlo := st.EHLOName
	if ehlo == "" {
		ehlo, _ = os.Hostname()
	}
	if ehlo == "" || strings.ContainsAny(ehlo, " \r\n") {
		ehlo = "localhost"
	}
	var eps []Endpoint
	for _, e := range st.Endpoints {
		eps = append(eps, Endpoint{Host: e.Host, Port: e.Port, Mode: e.StartTLSMode()})
	}
	s := &Service{
		opts: opts, log: opts.Logger,
		runner: &runner{
			res: res, guard: g, roots: roots, outbound: outbound, dkim: opts.DKIM, endpoints: eps,
			dnsbl: st.DNSBLZones, reportAddrs: st.Reports.Addresses, ehlo: ehlo,
		},
		ptr:     newPTRCache(res),
		reportQ: make(chan queuedReport, 32),
	}
	return s, nil
}

// OwnDomains are the domains checked: policy.local_domains and the company
// context's domains, deduplicated, at most maxDomains.
func (s *Service) OwnDomains() []string {
	seen := map[string]bool{}
	var out []string
	add := func(ds []string) {
		for _, d := range ds {
			d = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
			if d == "" || seen[d] || len(out) >= maxDomains {
				continue
			}
			seen[d] = true
			out = append(out, d)
		}
	}
	add(s.opts.LocalDomains)
	if s.opts.Domains != nil {
		add(s.opts.Domains())
	}
	return out
}

// isOwn says whether d is an own domain or under one.
func (s *Service) isOwn(d string) (string, bool) {
	d = strings.ToLower(d)
	for _, o := range s.OwnDomains() {
		if d == o || strings.HasSuffix(d, "."+o) {
			return o, true
		}
	}
	return "", false
}

// Run schedules runs until ctx ends: the first shortly after start, then
// every interval with up to 10% jitter. It also stores queued reports.
func (s *Service) Run(ctx context.Context) {
	go s.storeReports(ctx)
	first := 5*time.Second + rand.N(5*time.Second)
	t := time.NewTimer(first)
	defer t.Stop()
	s.setNext(time.Now().Add(first))
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		s.runAll(ctx, false)
		iv := s.opts.Settings.Interval
		next := iv + time.Duration(rand.Int64N(int64(iv/10)+1)) - iv/20
		s.setNext(time.Now().Add(next))
		t.Reset(next)
	}
}

func (s *Service) setNext(t time.Time) {
	s.mu.Lock()
	s.nextRun = t
	s.mu.Unlock()
}

// CheckNow starts a run (of one domain, or all for "") and waits for it up
// to wait. It reports whether the run finished in that time.
func (s *Service) CheckNow(ctx context.Context, domain string, wait time.Duration) (bool, error) {
	if domain != "" {
		own := false
		for _, d := range s.OwnDomains() {
			if d == domain {
				own = true
			}
		}
		if !own {
			return false, ErrUnknown
		}
	}
	s.mu.Lock()
	if s.running {
		s.mu.Unlock()
		return false, ErrBusy
	}
	if since := time.Since(s.lastManual); since < s.opts.ManualEvery {
		s.mu.Unlock()
		return false, fmt.Errorf("%w: wait %ds", ErrRateLimited, int((s.opts.ManualEvery-since).Seconds())+1)
	}
	s.lastManual = time.Now()
	s.mu.Unlock()
	done := make(chan struct{})
	go func() {
		defer close(done)
		// Detached from the request: a run that outlives it still finishes
		// and is stored.
		rctx := context.WithoutCancel(ctx)
		if domain == "" {
			s.runAll(rctx, true)
		} else {
			s.runDomains(rctx, []string{domain}, true)
		}
	}()
	select {
	case <-done:
		return true, nil
	case <-time.After(wait):
		return false, nil
	case <-ctx.Done():
		return false, nil
	}
}

// RetryAfter is how long until a manual run is allowed again.
func (s *Service) RetryAfter() time.Duration {
	s.mu.Lock()
	defer s.mu.Unlock()
	return max(0, s.opts.ManualEvery-time.Since(s.lastManual))
}

func (s *Service) runAll(ctx context.Context, manual bool) {
	s.runDomains(ctx, s.OwnDomains(), manual)
}

func (s *Service) runDomains(ctx context.Context, domains []string, manual bool) {
	if !s.runMu.TryLock() {
		return
	}
	defer s.runMu.Unlock()
	s.mu.Lock()
	s.running, s.lastStart = true, time.Now()
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		s.running, s.lastEnd = false, time.Now()
		s.mu.Unlock()
	}()
	sctx, cancel := context.WithTimeout(ctx, s.opts.Settings.DomainTimeout)
	shared := s.runner.shared(sctx)
	cancel()
	for _, d := range domains {
		if ctx.Err() != nil {
			return
		}
		start := time.Now()
		dctx, cancel := context.WithTimeout(ctx, s.opts.Settings.DomainTimeout)
		checks := s.runner.domain(dctx, d)
		cancel()
		checks = append(checks, shared...)
		SortChecks(checks)
		if err := s.save(ctx, d, start, checks, manual); err != nil {
			s.log.Error("posture: storing results failed", "domain", d, "error", err)
		}
	}
}

func (s *Service) save(ctx context.Context, domain string, start time.Time, checks []Check, manual bool) error {
	rows := make([]store.PostureCheck, 0, len(checks))
	statuses := map[string]Status{}
	for _, c := range checks {
		data, err := json.Marshal(c)
		if err != nil {
			return err
		}
		rows = append(rows, store.PostureCheck{Key: clip(c.Key(), 700), Family: c.Family, Status: string(c.Status), Code: c.Code, Data: string(data)})
		statuses[clip(c.Key(), 700)] = c.Status
	}
	sj, _ := json.Marshal(statuses)
	overall := Overall(checks)
	run := &store.PostureRun{Domain: domain, StartedAt: start, DurationMs: time.Since(start).Milliseconds(), Status: string(overall), Statuses: string(sj), Manual: manual}
	changes, err := s.opts.Store.SavePostureRun(context.WithoutCancel(ctx), run, rows)
	if err != nil {
		return err
	}
	for _, ch := range changes {
		to := Status(ch.To)
		if to.Bad() {
			s.log.Warn("posture: check is "+ch.To, "domain", domain, "check", ch.Key, "code", ch.Code, "was", ch.From)
		} else if Status(ch.From).Bad() {
			s.log.Info("posture: check recovered", "domain", domain, "check", ch.Key, "status", ch.To, "was", ch.From)
		}
	}
	s.log.Info("posture: run finished", "domain", domain, "status", overall, "checks", len(checks), "changes", len(changes), "ms", run.DurationMs, "manual", manual)
	return nil
}

// State is the scheduler's state.
type State struct {
	Enabled  bool       `json:"enabled"`
	Running  bool       `json:"running"`
	Interval string     `json:"interval"`
	LastRun  *time.Time `json:"last_run,omitempty"`
	NextRun  *time.Time `json:"next_run,omitempty"`
}

func optTime(t time.Time) *time.Time {
	if t.IsZero() {
		return nil
	}
	u := t.UTC()
	return &u
}

func (s *Service) state() State {
	s.mu.Lock()
	defer s.mu.Unlock()
	return State{Enabled: true, Running: s.running, Interval: s.opts.Settings.Interval.String(), LastRun: optTime(s.lastEnd), NextRun: optTime(s.nextRun)}
}

// CheckView is a stored check with its history fields.
type CheckView struct {
	Check
	Since     time.Time `json:"since"`
	CheckedAt time.Time `json:"checked_at"`
}

// FamilyView is a tile: the family's worst check.
type FamilyView struct {
	Family string            `json:"family"`
	Status Status            `json:"status"`
	Code   string            `json:"code"`
	Params map[string]string `json:"params,omitempty"`
	Target string            `json:"target"`
	Since  time.Time         `json:"since"`
	Checks int               `json:"checks"`
	Bad    int               `json:"bad"`
}

// DomainSummary is one domain in the list.
type DomainSummary struct {
	Domain    string       `json:"domain"`
	Status    Status       `json:"status"`
	CheckedAt *time.Time   `json:"checked_at,omitempty"`
	Families  []FamilyView `json:"families"`
}

// Overview is GET /api/posture.
type Overview struct {
	State
	Domains []DomainSummary `json:"domains"`
}

func decodeChecks(rows []store.PostureCheck) map[string][]CheckView {
	out := map[string][]CheckView{}
	for _, r := range rows {
		var c Check
		if err := json.Unmarshal([]byte(r.Data), &c); err != nil {
			continue
		}
		out[r.Domain] = append(out[r.Domain], CheckView{Check: c, Since: r.Since.UTC(), CheckedAt: r.CheckedAt.UTC()})
	}
	for d := range out {
		cs := out[d]
		slices.SortStableFunc(cs, func(a, b CheckView) int {
			ia, ib := slices.Index(Families, a.Family), slices.Index(Families, b.Family)
			if ia != ib {
				return ia - ib
			}
			if a.Name != b.Name {
				return strings.Compare(a.Name, b.Name)
			}
			return strings.Compare(a.Target, b.Target)
		})
	}
	return out
}

func summarize(domain string, cs []CheckView) DomainSummary {
	ds := DomainSummary{Domain: domain, Status: StatusUnknown, Families: []FamilyView{}}
	if len(cs) == 0 {
		return ds
	}
	plain := make([]Check, len(cs))
	var latest time.Time
	for i, c := range cs {
		plain[i] = c.Check
		if c.CheckedAt.After(latest) {
			latest = c.CheckedAt
		}
	}
	ds.Status = Overall(plain)
	ds.CheckedAt = optTime(latest)
	for _, f := range Families {
		var fam []CheckView
		for _, c := range cs {
			if c.Family == f {
				fam = append(fam, c)
			}
		}
		if len(fam) == 0 {
			continue
		}
		w := fam[0]
		bad := 0
		for _, c := range fam {
			if Worse(c.Status, w.Status) {
				w = c
			}
			if c.Status.Bad() {
				bad++
			}
		}
		since := w.Since
		for _, c := range fam {
			if c.Status == w.Status && c.Since.Before(since) {
				since = c.Since
			}
		}
		ds.Families = append(ds.Families, FamilyView{Family: f, Status: w.Status, Code: w.Code, Params: w.Params, Target: w.Target, Since: since, Checks: len(fam), Bad: bad})
	}
	return ds
}

// Overview lists the domains with their tiles.
func (s *Service) Overview(ctx context.Context) (*Overview, error) {
	rows, err := s.opts.Store.PostureChecks(ctx, "")
	if err != nil {
		return nil, err
	}
	by := decodeChecks(rows)
	out := &Overview{State: s.state(), Domains: []DomainSummary{}}
	if out.LastRun == nil {
		if runs, err := s.opts.Store.LastPostureRuns(ctx); err == nil {
			var last time.Time
			for _, r := range runs {
				if r.StartedAt.After(last) {
					last = r.StartedAt
				}
			}
			out.LastRun = optTime(last)
		}
	}
	for _, d := range s.OwnDomains() {
		out.Domains = append(out.Domains, summarize(d, by[d]))
	}
	return out, nil
}

// ChangeView is one status change.
type ChangeView struct {
	At     time.Time `json:"at"`
	Key    string    `json:"key"`
	Family string    `json:"family"`
	From   string    `json:"from"`
	To     string    `json:"to"`
	Code   string    `json:"code"`
}

// DayStatus is the worst run status of one day.
type DayStatus struct {
	Day    string `json:"day"`
	Status Status `json:"status"`
	Runs   int    `json:"runs"`
}

// DomainDetail is GET /api/posture/{domain}.
type DomainDetail struct {
	State
	DomainSummary
	Checks   []CheckView  `json:"checks"`
	Changes  []ChangeView `json:"changes"`
	Timeline []DayStatus  `json:"timeline"`
}

// Domain returns one domain's checks and history.
func (s *Service) Domain(ctx context.Context, domain string) (*DomainDetail, error) {
	own := false
	for _, d := range s.OwnDomains() {
		if d == domain {
			own = true
		}
	}
	if !own {
		return nil, ErrUnknown
	}
	rows, err := s.opts.Store.PostureChecks(ctx, domain)
	if err != nil {
		return nil, err
	}
	cs := decodeChecks(rows)[domain]
	if cs == nil {
		cs = []CheckView{}
	}
	out := &DomainDetail{State: s.state(), DomainSummary: summarize(domain, cs), Checks: cs, Changes: []ChangeView{}, Timeline: []DayStatus{}}
	since := time.Now().Add(-store.PostureKeep)
	chs, err := s.opts.Store.PostureChanges(ctx, domain, since, 500)
	if err != nil {
		return nil, err
	}
	for _, c := range chs {
		out.Changes = append(out.Changes, ChangeView{At: c.At.UTC(), Key: c.Key, Family: c.Family, From: c.From, To: c.To, Code: c.Code})
	}
	runs, err := s.opts.Store.PostureRuns(ctx, domain, time.Now().AddDate(0, 0, -30), 5000)
	if err != nil {
		return nil, err
	}
	for _, r := range runs {
		day := r.StartedAt.UTC().Format(time.DateOnly)
		n := len(out.Timeline)
		if n == 0 || out.Timeline[n-1].Day != day {
			out.Timeline = append(out.Timeline, DayStatus{Day: day, Status: Status(r.Status), Runs: 1})
			continue
		}
		out.Timeline[n-1].Runs++
		if Worse(Status(r.Status), out.Timeline[n-1].Status) {
			out.Timeline[n-1].Status = Status(r.Status)
		}
	}
	return out, nil
}

// Problem is a check in warn or fail, for GET /api/stats/problems.
type Problem struct {
	Domain string            `json:"domain"`
	Family string            `json:"family"`
	Name   string            `json:"name"`
	Target string            `json:"target"`
	Status Status            `json:"status"`
	Code   string            `json:"code"`
	Params map[string]string `json:"params,omitempty"`
	Since  time.Time         `json:"since"`
}

// Problems lists the checks in warn or fail, failures first.
func (s *Service) Problems(ctx context.Context) ([]Problem, error) {
	rows, err := s.opts.Store.PostureChecks(ctx, "")
	if err != nil {
		return nil, err
	}
	own := map[string]bool{}
	for _, d := range s.OwnDomains() {
		own[d] = true
	}
	out := []Problem{}
	for d, cs := range decodeChecks(rows) {
		if !own[d] {
			continue
		}
		for _, c := range cs {
			if c.Status.Bad() {
				out = append(out, Problem{Domain: d, Family: c.Family, Name: c.Name, Target: c.Target, Status: c.Status, Code: c.Code, Params: c.Params, Since: c.Since})
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Problem) int {
		if Worse(a.Status, b.Status) {
			return -1
		}
		if Worse(b.Status, a.Status) {
			return 1
		}
		if a.Domain != b.Domain {
			return strings.Compare(a.Domain, b.Domain)
		}
		return strings.Compare(a.Family+a.Name+a.Target, b.Family+b.Name+b.Target)
	})
	if len(out) > 50 {
		out = out[:50]
	}
	return out, nil
}
