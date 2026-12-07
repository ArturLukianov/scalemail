// Package reports is the built-in plugin "reports": it takes DMARC
// aggregate reports and SMTP TLS reports out of inbound mail addressed to
// the configured report addresses (posture.reports.addresses) and hands
// them to the posture service for storage.
//
// It never adds a finding or score: a report never changes what happens to
// a message, and report data never changes filtering. Configure it in phase
// network after auth, so that the report mail's own DMARC result
// (auth.dmarc) is known and stored with the report: anybody can send a
// report, and the console marks those that did not pass DMARC.
//
// Parse failures (oversized after decompression, malformed XML, a zip with
// too many entries) are recorded as the annotations reports.status=error
// and reports.error; the mail is delivered as any other.
package reports

import (
	"context"
	"errors"
	"net/mail"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"scalemail/internal/core"
	"scalemail/internal/plugins"
	"scalemail/internal/posture"
	rp "scalemail/internal/posture/reports"
)

const (
	ID = "reports"

	// AnnotationDiscard asks the milter to accept and drop the message
	// (posture.reports.deliver: false, every recipient a report address).
	// Built-in plugins only.
	AnnotationDiscard = "reports.discard"
)

// Sink stores parsed reports; *posture.Service.
type Sink interface {
	ReportAddresses() []string
	DeliverReports() bool
	ReportDomain(f rp.Found) string
	SubmitReport(f rp.Found, meta posture.ReportMeta) bool
}

type settings struct {
	// MaxReportBytes bounds a report after decompression; default 10 MiB.
	MaxReportBytes int64 `yaml:"max_report_bytes"`
	// MaxRecords bounds the records of one report; default 20000.
	MaxRecords int `yaml:"max_records"`
}

func init() {
	plugins.Register(ID, func(decode func(into any) error) (core.Plugin, error) {
		var s settings
		if err := decode(&s); err != nil {
			return nil, err
		}
		return New(s.MaxReportBytes, s.MaxRecords), nil
	})
}

// Plugin is safe for concurrent use.
type Plugin struct {
	sink atomic.Pointer[sinkBox]
	lim  rp.Limits
}

type sinkBox struct{ s Sink }

// New returns the plugin; zero limits take the defaults.
func New(maxBytes int64, maxRecords int) *Plugin {
	return &Plugin{lim: rp.Limits{MaxReportBytes: maxBytes, MaxRecords: maxRecords}}
}

// SetSink connects the plugin to the posture service. Without one the
// plugin does nothing.
func (p *Plugin) SetSink(s Sink) { p.sink.Store(&sinkBox{s: s}) }

func (p *Plugin) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        ID,
		Version:     "1.0.0",
		Description: "Takes DMARC aggregate and TLS reports addressed to the report addresses into Domain posture; never scores",
	}
}

func fromDomain(m *core.Message) string {
	a, err := mail.ParseAddress(m.Header().Get("From"))
	if err != nil {
		return ""
	}
	at := strings.LastIndexByte(a.Address, '@')
	if at < 0 {
		return ""
	}
	d := strings.ToLower(a.Address[at+1:])
	if len(d) > 253 {
		return ""
	}
	return d
}

func (p *Plugin) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	box := p.sink.Load()
	if box == nil || m.Direction != core.Inbound {
		return core.Delta{}, nil
	}
	sink := box.s
	addrs := sink.ReportAddresses()
	if len(addrs) == 0 {
		return core.Delta{}, nil
	}
	matched, all := 0, len(m.Envelope.RcptTo) > 0
	for _, r := range m.Envelope.RcptTo {
		r = strings.ToLower(strings.Trim(strings.TrimSpace(r), "<>"))
		if slices.Contains(addrs, r) {
			matched++
		} else {
			all = false
		}
	}
	if matched == 0 {
		return core.Delta{}, nil
	}
	ann := map[string]string{}
	d := core.Delta{Annotations: ann, Metrics: map[string]float64{}}
	if all && !sink.DeliverReports() {
		ann[AnnotationDiscard] = "true"
	}
	if err := ctx.Err(); err != nil {
		return d, err
	}
	found, err := rp.Extract(m.Raw, p.lim)
	if err != nil {
		ann["reports.status"] = "error"
		ann["reports.error"] = reason(err)
		return d, nil
	}
	kind, org, id, records := "", "", "", 0
	switch {
	case found.DMARC != nil:
		kind, org, id, records = "dmarc", found.DMARC.OrgName, found.DMARC.ReportID, len(found.DMARC.Records)
	case found.TLS != nil:
		kind, org, id = "tlsrpt", found.TLS.OrgName, found.TLS.ReportID
		for _, pl := range found.TLS.Policies {
			records += len(pl.Failures)
		}
	}
	ann["reports.kind"] = kind
	ann["reports.org"] = clip(org, 128)
	ann["reports.id"] = clip(id, 128)
	d.Metrics["records"] = float64(records)
	domain := sink.ReportDomain(found)
	if domain == "" {
		ann["reports.status"] = "ignored"
		ann["reports.error"] = "the report is not about an own domain"
		return d, nil
	}
	ann["reports.domain"] = domain
	meta := posture.ReportMeta{MessageID: m.ID, FromDomain: fromDomain(m), DMARCResult: m.Annotations["auth.dmarc"], ReceivedAt: m.ReceivedAt}
	if !sink.SubmitReport(found, meta) {
		ann["reports.status"] = "error"
		ann["reports.error"] = "report queue full"
		return d, nil
	}
	ann["reports.status"] = "accepted"
	if meta.DMARCResult != "pass" {
		ann["reports.authenticated"] = "false"
	} else {
		ann["reports.authenticated"] = "true"
	}
	return d, nil
}

// reason is a short, fixed description of a parse failure (no report
// content in it).
func reason(err error) string {
	switch {
	case errors.Is(err, rp.ErrTooLarge):
		return "report larger than " + strconv.Itoa(int(rp.DefaultLimits.MaxReportBytes>>20)) + " MiB after decompression"
	case errors.Is(err, rp.ErrPartTooLarge):
		return "attachment too large"
	case errors.Is(err, rp.ErrZip):
		return clip(err.Error(), 160)
	case errors.Is(err, rp.ErrNoReport):
		return "no report attachment"
	case errors.Is(err, rp.ErrMalformed):
		return clip(err.Error(), 160)
	}
	return "unreadable report"
}

func clip(s string, n int) string {
	s = strings.ToValidUTF8(s, "")
	if len(s) > n {
		return s[:n]
	}
	return s
}
