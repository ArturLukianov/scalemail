package store

import (
	"context"
	"errors"
	"fmt"
	"time"

	"gorm.io/gorm"
)

// Reports others send about the own domains: DMARC aggregate reports (RFC
// 7489) and SMTP TLS reports (RFC 8460). Everything in them was written by
// whoever sent the mail; package posture validates and bounds it.

// DMARCReport is one aggregate report.
type DMARCReport struct {
	ID       uint      `gorm:"primaryKey;autoIncrement"`
	OrgName  string    `gorm:"size:256;not null;uniqueIndex:idx_dmarc_report,priority:1"`
	ReportID string    `gorm:"size:256;not null;uniqueIndex:idx_dmarc_report,priority:2"`
	Email    string    `gorm:"size:256;not null;default:''"`
	Domain   string    `gorm:"size:253;not null;index:idx_dmarc_domain,priority:1"`
	BeginAt  time.Time `gorm:"not null"`
	EndAt    time.Time `gorm:"not null;index:idx_dmarc_domain,priority:2"`
	// Published policy as the reporter saw it.
	PolicyP   string `gorm:"size:16;not null;default:''"`
	PolicySP  string `gorm:"size:16;not null;default:''"`
	PolicyPct int    `gorm:"not null;default:100"`
	ADKIM     string `gorm:"size:4;not null;default:''"`
	ASPF      string `gorm:"size:4;not null;default:''"`
	// The report mail itself: gateway message ID, From domain and its DMARC
	// result. Authenticated is a DMARC pass; anybody can send a report.
	MessageID     string    `gorm:"size:32;not null;default:''"`
	MailFrom      string    `gorm:"size:253;not null;default:''"`
	DMARCResult   string    `gorm:"size:16;not null;default:''"`
	Authenticated bool      `gorm:"not null;default:false"`
	Records       int       `gorm:"not null"`
	Messages      int64     `gorm:"not null"`
	Pass          int64     `gorm:"not null"` // messages with aligned SPF or DKIM
	Truncated     bool      `gorm:"not null;default:false"`
	ReceivedAt    time.Time `gorm:"not null;index"`
}

// DMARCRecord is one row of an aggregate report.
type DMARCRecord struct {
	ID           uint   `gorm:"primaryKey;autoIncrement"`
	ReportID     uint   `gorm:"not null;index"`
	SourceIP     string `gorm:"size:45;not null;index"`
	Count        int64  `gorm:"not null"`
	Disposition  string `gorm:"size:16;not null;default:''"`
	DKIMAligned  string `gorm:"size:16;not null;default:''"` // policy_evaluated dkim
	SPFAligned   string `gorm:"size:16;not null;default:''"` // policy_evaluated spf
	DKIMResult   string `gorm:"size:16;not null;default:''"` // auth_results, best of the signatures
	SPFResult    string `gorm:"size:16;not null;default:''"`
	DKIMDomains  string `gorm:"size:600;not null;default:''"` // "domain/selector=result, ..."
	SPFDomain    string `gorm:"size:253;not null;default:''"`
	HeaderFrom   string `gorm:"size:253;not null;default:''"`
	EnvelopeFrom string `gorm:"size:253;not null;default:''"`
	Reason       string `gorm:"size:128;not null;default:''"`
}

// TLSReport is one SMTP TLS report.
type TLSReport struct {
	ID            uint      `gorm:"primaryKey;autoIncrement"`
	OrgName       string    `gorm:"size:256;not null;uniqueIndex:idx_tls_report,priority:1"`
	ReportID      string    `gorm:"size:256;not null;uniqueIndex:idx_tls_report,priority:2"`
	Contact       string    `gorm:"size:256;not null;default:''"`
	Domain        string    `gorm:"size:253;not null;index:idx_tls_domain,priority:1"`
	BeginAt       time.Time `gorm:"not null"`
	EndAt         time.Time `gorm:"not null;index:idx_tls_domain,priority:2"`
	MessageID     string    `gorm:"size:32;not null;default:''"`
	MailFrom      string    `gorm:"size:253;not null;default:''"`
	DMARCResult   string    `gorm:"size:16;not null;default:''"`
	Authenticated bool      `gorm:"not null;default:false"`
	Success       int64     `gorm:"not null"`
	Failure       int64     `gorm:"not null"`
	Truncated     bool      `gorm:"not null;default:false"`
	ReceivedAt    time.Time `gorm:"not null;index"`
}

// TLSReportPolicy is one policy section of a TLS report about an own domain.
type TLSReportPolicy struct {
	ID           uint   `gorm:"primaryKey;autoIncrement"`
	ReportID     uint   `gorm:"not null;index"`
	PolicyType   string `gorm:"size:16;not null"`
	PolicyDomain string `gorm:"size:253;not null"`
	MXHosts      string `gorm:"size:600;not null;default:''"`
	PolicyText   string `gorm:"type:text;not null;default:''"`
	Success      int64  `gorm:"not null"`
	Failure      int64  `gorm:"not null"`
}

// TLSReportFailure is one failure detail of a TLS report.
type TLSReportFailure struct {
	ID          uint   `gorm:"primaryKey;autoIncrement"`
	ReportID    uint   `gorm:"not null;index"`
	PolicyID    uint   `gorm:"not null"`
	ResultType  string `gorm:"size:64;not null"`
	SendingIP   string `gorm:"size:45;not null;default:''"`
	ReceivingMX string `gorm:"size:253;not null;default:''"`
	ReceivingIP string `gorm:"size:45;not null;default:''"`
	Count       int64  `gorm:"not null"`
	Reason      string `gorm:"size:256;not null;default:''"`
}

func isDup(err error) bool { return errors.Is(err, gorm.ErrDuplicatedKey) }

// AddDMARCReport stores a report with its records; ErrDuplicate when the
// reporter already sent one with the same ID.
func (s *DB) AddDMARCReport(ctx context.Context, r *DMARCReport, recs []DMARCRecord) error {
	r.ReceivedAt = dbTime(r.ReceivedAt)
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var n int64
		if err := tx.Model(&DMARCReport{}).Where("org_name = ? AND report_id = ?", r.OrgName, r.ReportID).Count(&n).Error; err != nil {
			return err
		}
		if n > 0 {
			return ErrDuplicate
		}
		if err := tx.Create(r).Error; err != nil {
			if isDup(err) {
				return ErrDuplicate
			}
			return err
		}
		for i := range recs {
			recs[i].ReportID = r.ID
		}
		if len(recs) > 0 {
			return tx.CreateInBatches(recs, 500).Error
		}
		return nil
	})
	if errors.Is(err, ErrDuplicate) {
		return err
	}
	if err != nil {
		return fmt.Errorf("store: dmarc report: %w", err)
	}
	return nil
}

// AddTLSReport stores a TLS report; ErrDuplicate as for DMARC. The
// failures' PolicyID is the index into pols on input.
func (s *DB) AddTLSReport(ctx context.Context, r *TLSReport, pols []TLSReportPolicy, fails []TLSReportFailure) error {
	r.ReceivedAt = dbTime(r.ReceivedAt)
	err := s.db.WithContext(ctx).Transaction(func(tx *gorm.DB) error {
		var n int64
		if err := tx.Model(&TLSReport{}).Where("org_name = ? AND report_id = ?", r.OrgName, r.ReportID).Count(&n).Error; err != nil {
			return err
		}
		if n > 0 {
			return ErrDuplicate
		}
		if err := tx.Create(r).Error; err != nil {
			if isDup(err) {
				return ErrDuplicate
			}
			return err
		}
		for i := range pols {
			pols[i].ReportID = r.ID
			if err := tx.Create(&pols[i]).Error; err != nil {
				return err
			}
		}
		for i := range fails {
			fails[i].ReportID = r.ID
			if idx := int(fails[i].PolicyID); idx < len(pols) {
				fails[i].PolicyID = pols[idx].ID
			}
		}
		if len(fails) > 0 {
			return tx.CreateInBatches(fails, 500).Error
		}
		return nil
	})
	if errors.Is(err, ErrDuplicate) {
		return err
	}
	if err != nil {
		return fmt.Errorf("store: tls report: %w", err)
	}
	return nil
}

// DMARCReports lists a domain's reports whose period ends at or after
// since, newest first.
func (s *DB) DMARCReports(ctx context.Context, domain string, since time.Time, limit int) ([]DMARCReport, error) {
	var out []DMARCReport
	err := s.db.WithContext(ctx).Where("domain = ? AND end_at >= ?", domain, dbTime(since)).
		Order("end_at DESC, id DESC").Limit(limit).Find(&out).Error
	if err != nil {
		return nil, fmt.Errorf("store: dmarc reports: %w", err)
	}
	return out, nil
}

// DMARCSource aggregates the records of one source address.
type DMARCSource struct {
	SourceIP    string
	Messages    int64
	Pass        int64 // aligned SPF or DKIM
	DKIMPass    int64 // aligned DKIM
	SPFPass     int64 // aligned SPF
	Reporters   int64
	HeaderFrom  string // one of the From domains seen
	Disposition string // the strictest disposition applied
}

const passExpr = "CASE WHEN r.dkim_aligned = 'pass' OR r.spf_aligned = 'pass' THEN r.count ELSE 0 END"

// DMARCSources aggregates a domain's records by source address.
func (s *DB) DMARCSources(ctx context.Context, domain string, since time.Time, limit int) ([]DMARCSource, error) {
	var out []DMARCSource
	err := s.db.WithContext(ctx).Table("dmarc_records AS r").
		Select("r.source_ip AS source_ip, SUM(r.count) AS messages, SUM("+passExpr+") AS pass, "+
			"SUM(CASE WHEN r.dkim_aligned = 'pass' THEN r.count ELSE 0 END) AS dkim_pass, "+
			"SUM(CASE WHEN r.spf_aligned = 'pass' THEN r.count ELSE 0 END) AS spf_pass, "+
			"COUNT(DISTINCT p.org_name) AS reporters, MAX(r.header_from) AS header_from, MAX(r.disposition) AS disposition").
		Joins("JOIN dmarc_reports AS p ON p.id = r.report_id").
		Where("p.domain = ? AND p.end_at >= ?", domain, dbTime(since)).
		Group("r.source_ip").Order("messages DESC, r.source_ip").Limit(limit).Scan(&out).Error
	if err != nil {
		return nil, fmt.Errorf("store: dmarc sources: %w", err)
	}
	return out, nil
}

// Counted is a label with a message count.
type Counted struct {
	Label string
	Count int64
}

// DMARCDispositions sums a domain's messages by the disposition applied.
func (s *DB) DMARCDispositions(ctx context.Context, domain string, since time.Time) ([]Counted, error) {
	var out []Counted
	err := s.db.WithContext(ctx).Table("dmarc_records AS r").
		Select("r.disposition AS label, SUM(r.count) AS count").
		Joins("JOIN dmarc_reports AS p ON p.id = r.report_id").
		Where("p.domain = ? AND p.end_at >= ?", domain, dbTime(since)).
		Group("r.disposition").Order("count DESC").Scan(&out).Error
	if err != nil {
		return nil, fmt.Errorf("store: dmarc dispositions: %w", err)
	}
	return out, nil
}

// DMARCSourceRecord is a record of one source with its report.
type DMARCSourceRecord struct {
	DMARCRecord
	OrgName       string
	ReportKey     string `gorm:"column:report_key"`
	BeginAt       time.Time
	EndAt         time.Time
	Authenticated bool
}

// DMARCSourceRecords lists a source address's records in the window.
func (s *DB) DMARCSourceRecords(ctx context.Context, domain, ip string, since time.Time, limit int) ([]DMARCSourceRecord, error) {
	var out []DMARCSourceRecord
	err := s.db.WithContext(ctx).Table("dmarc_records AS r").
		Select("r.*, p.org_name AS org_name, p.report_id AS report_key, p.begin_at AS begin_at, p.end_at AS end_at, p.authenticated AS authenticated").
		Joins("JOIN dmarc_reports AS p ON p.id = r.report_id").
		Where("p.domain = ? AND p.end_at >= ? AND r.source_ip = ?", domain, dbTime(since), ip).
		Order("p.end_at DESC, r.id").Limit(limit).Scan(&out).Error
	if err != nil {
		return nil, fmt.Errorf("store: dmarc source records: %w", err)
	}
	return out, nil
}

// GetDMARCReport returns a report with up to limit records.
func (s *DB) GetDMARCReport(ctx context.Context, id uint, limit int) (*DMARCReport, []DMARCRecord, error) {
	var r DMARCReport
	if err := s.db.WithContext(ctx).First(&r, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, ErrNotFound
		}
		return nil, nil, fmt.Errorf("store: dmarc report: %w", err)
	}
	var recs []DMARCRecord
	if err := s.db.WithContext(ctx).Where("report_id = ?", id).Order("count DESC, id").Limit(limit).Find(&recs).Error; err != nil {
		return nil, nil, fmt.Errorf("store: dmarc report: %w", err)
	}
	return &r, recs, nil
}

// TLSReports lists a domain's TLS reports in the window, newest first.
func (s *DB) TLSReports(ctx context.Context, domain string, since time.Time, limit int) ([]TLSReport, error) {
	var out []TLSReport
	err := s.db.WithContext(ctx).Where("domain = ? AND end_at >= ?", domain, dbTime(since)).
		Order("end_at DESC, id DESC").Limit(limit).Find(&out).Error
	if err != nil {
		return nil, fmt.Errorf("store: tls reports: %w", err)
	}
	return out, nil
}

// TLSFailureAgg aggregates failure details.
type TLSFailureAgg struct {
	ResultType  string
	ReceivingMX string
	SendingIP   string
	ReceivingIP string
	Count       int64
	Reporters   int64
}

// TLSFailures aggregates a domain's failure details in the window.
func (s *DB) TLSFailures(ctx context.Context, domain string, since time.Time, limit int) ([]TLSFailureAgg, error) {
	var out []TLSFailureAgg
	err := s.db.WithContext(ctx).Table("tls_report_failures AS f").
		Select("f.result_type AS result_type, f.receiving_mx AS receiving_mx, f.sending_ip AS sending_ip, "+
			"MAX(f.receiving_ip) AS receiving_ip, SUM(f.count) AS count, COUNT(DISTINCT p.org_name) AS reporters").
		Joins("JOIN tls_reports AS p ON p.id = f.report_id").
		Where("p.domain = ? AND p.end_at >= ?", domain, dbTime(since)).
		Group("f.result_type, f.receiving_mx, f.sending_ip").Order("count DESC").Limit(limit).Scan(&out).Error
	if err != nil {
		return nil, fmt.Errorf("store: tls failures: %w", err)
	}
	return out, nil
}

// GetTLSReport returns a TLS report with its policies and failures.
func (s *DB) GetTLSReport(ctx context.Context, id uint, limit int) (*TLSReport, []TLSReportPolicy, []TLSReportFailure, error) {
	var r TLSReport
	if err := s.db.WithContext(ctx).First(&r, id).Error; err != nil {
		if errors.Is(err, gorm.ErrRecordNotFound) {
			return nil, nil, nil, ErrNotFound
		}
		return nil, nil, nil, fmt.Errorf("store: tls report: %w", err)
	}
	var pols []TLSReportPolicy
	if err := s.db.WithContext(ctx).Where("report_id = ?", id).Order("id").Find(&pols).Error; err != nil {
		return nil, nil, nil, err
	}
	var fails []TLSReportFailure
	if err := s.db.WithContext(ctx).Where("report_id = ?", id).Order("count DESC, id").Limit(limit).Find(&fails).Error; err != nil {
		return nil, nil, nil, err
	}
	return &r, pols, fails, nil
}
