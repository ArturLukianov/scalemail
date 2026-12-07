// Command collect exports the mail a deployment collected (the gateway's
// database and, with -with-raw, its raw message archive) as a labelled
// dataset skeleton for the evaluation:
//
//	messages.jsonl  one JSON object per message: times, would-be
//	                disposition, score, rules, campaign, trap flag, sizes
//	                and an empty "label" to fill in by hand
//	daily.csv       counts per day and disposition
//	raw/<id>.eml    the raw messages, only with -with-raw, each with its
//	raw/<id>.json   sidecar (envelope, recorded annotations and findings)
//	                for eval/replay
//
// It only reads. Run it on a copy of the database (the nightly backup) or
// on the live one, which it opens with query_only. With -anonymise the
// recipients' local parts are replaced by a salted hash (a new random salt
// per export, never written out), so the export can go into a public
// repository; subjects and senders are left out then as well, since
// attackers often put the recipient's name in them.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/csv"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"scalemail/internal/archive"
	"scalemail/internal/campaigns"
	"scalemail/internal/store"
)

type options struct {
	db, archiveDir, out string
	since, until        time.Time
	anonymise, withRaw  bool
}

// Record is one line of messages.jsonl.
type Record struct {
	ID          string             `json:"id"`
	ReceivedAt  time.Time          `json:"received_at"`
	Day         string             `json:"day"`
	Direction   string             `json:"direction"`
	ClientIP    string             `json:"client_ip,omitempty"`
	Helo        string             `json:"helo,omitempty"`
	Disposition string             `json:"disposition"` // what enforce mode does (would-be in monitor mode)
	Monitored   bool               `json:"monitored"`
	Score       int                `json:"score"`
	Reason      string             `json:"reason,omitempty"`
	Rules       []store.ExportRule `json:"rules"`
	CampaignID  string             `json:"campaign_id,omitempty"`
	Trap        bool               `json:"trap"`
	Size        int64              `json:"size"`
	Recipients  []string           `json:"recipients"`
	SenderDom   string             `json:"sender_domain,omitempty"`
	MailFrom    string             `json:"mail_from,omitempty"`
	HeaderFrom  string             `json:"header_from,omitempty"`
	Subject     string             `json:"subject,omitempty"`
	Raw         string             `json:"raw,omitempty"`
	Label       string             `json:"label"`
}

func main() {
	var o options
	var since, until string
	flag.StringVar(&o.db, "db", "/var/lib/scalemail/scalemail.db", "SQLite database of the gateway (or a backup copy)")
	flag.StringVar(&o.archiveDir, "archive", "/var/lib/scalemail/archive", "archive.dir of the gateway, for -with-raw")
	flag.StringVar(&o.out, "out", "", "output directory (created; must not hold an earlier export)")
	flag.StringVar(&since, "since", "", "first day, YYYY-MM-DD (default: everything)")
	flag.StringVar(&until, "until", "", "last day, YYYY-MM-DD, inclusive (default: today)")
	flag.BoolVar(&o.anonymise, "anonymise", false, "hash recipient local parts with a per-export salt; leave out senders and subjects")
	flag.BoolVar(&o.withRaw, "with-raw", false, "also copy the raw messages from the archive (never with -anonymise)")
	flag.Parse()
	if o.out == "" {
		fmt.Fprintln(os.Stderr, "collect: -out is required")
		os.Exit(2)
	}
	var err error
	if o.since, err = day(since, time.Time{}); err == nil {
		o.until, err = day(until, time.Now().UTC())
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "collect:", err)
		os.Exit(2)
	}
	o.until = o.until.Add(24 * time.Hour)
	n, err := run(context.Background(), o)
	if err != nil {
		fmt.Fprintln(os.Stderr, "collect:", err)
		os.Exit(1)
	}
	fmt.Printf("collect: %d messages written to %s\n", n, o.out)
}

func day(s string, def time.Time) (time.Time, error) {
	if s == "" {
		return def.Truncate(24 * time.Hour), nil
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil {
		return time.Time{}, fmt.Errorf("day %q: use YYYY-MM-DD", s)
	}
	return t, nil
}

func run(ctx context.Context, o options) (int, error) {
	if o.anonymise && o.withRaw {
		return 0, errors.New("-with-raw and -anonymise exclude each other: raw messages cannot be anonymised")
	}
	if err := os.Mkdir(o.out, 0o750); err != nil {
		return 0, err
	}
	quiet := slog.New(slog.NewTextHandler(io.Discard, nil))
	// query_only: the export never writes, even to a live database.
	db, err := store.Open(ctx, "sqlite", o.db+"?_pragma=query_only(1)&_pragma=busy_timeout(5000)", quiet)
	if err != nil {
		return 0, err
	}
	defer db.Close()

	camp, err := campaignOf(ctx, db, o.since, o.until)
	if err != nil {
		return 0, err
	}
	var arch *archive.Archive
	if o.withRaw {
		if arch, err = archive.New(archive.Options{Dir: o.archiveDir, Logger: quiet}); err != nil {
			return 0, err
		}
		if err := os.Mkdir(filepath.Join(o.out, "raw"), 0o750); err != nil {
			return 0, err
		}
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return 0, err
	}

	f, err := os.OpenFile(filepath.Join(o.out, "messages.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	daily := map[string]map[string]int{}
	n := 0
	err = db.Export(ctx, o.since, o.until, func(r store.ExportRow) error {
		rec := toRecord(r, camp[r.ID], o.anonymise, salt)
		if arch != nil && r.ArchivePath != "" {
			if err := copyRaw(arch, r, filepath.Join(o.out, "raw", r.ID+".eml")); err != nil {
				fmt.Fprintf(os.Stderr, "collect: %s: raw message not copied: %v\n", r.ID, err)
			} else {
				rec.Raw = "raw/" + r.ID + ".eml"
			}
		}
		if daily[rec.Day] == nil {
			daily[rec.Day] = map[string]int{}
		}
		daily[rec.Day][rec.Disposition]++
		daily[rec.Day]["total"]++
		if rec.Trap {
			daily[rec.Day]["trap"]++
		}
		n++
		return enc.Encode(rec)
	})
	if err != nil {
		return n, err
	}
	return n, writeDaily(filepath.Join(o.out, "daily.csv"), daily)
}

func toRecord(r store.ExportRow, campaign string, anon bool, salt []byte) Record {
	rec := Record{
		ID: r.ID, ReceivedAt: r.ReceivedAt.UTC(), Day: r.ReceivedAt.UTC().Format("2006-01-02"),
		Direction: r.Direction, ClientIP: r.ClientIP, Helo: r.Helo, Disposition: r.Disposition, Monitored: r.Monitored, Score: r.Score, Reason: r.Reason,
		Rules: r.Rules, CampaignID: campaign, Trap: r.Trap, Size: r.Size, Recipients: []string{},
	}
	if rec.Rules == nil {
		rec.Rules = []store.ExportRule{}
	}
	if _, d, ok := strings.Cut(r.MailFrom, "@"); ok {
		rec.SenderDom = strings.ToLower(d)
	}
	for _, rc := range r.RcptTo {
		if anon {
			rc = anonymise(rc, salt)
		}
		rec.Recipients = append(rec.Recipients, rc)
	}
	if !anon {
		rec.MailFrom, rec.HeaderFrom, rec.Subject = r.MailFrom, r.HeaderFrom, r.Subject
	}
	return rec
}

// anonymise keeps the domain and replaces the local part with 16 hex
// digits of SHA-256(salt, lower-case local part): the same address gives
// the same value within one export and nothing linkable across exports.
func anonymise(addr string, salt []byte) string {
	local, domain, ok := strings.Cut(strings.ToLower(strings.TrimSpace(addr)), "@")
	if !ok {
		domain = "invalid"
	}
	h := sha256.New()
	h.Write(salt)
	h.Write([]byte(local))
	return hex.EncodeToString(h.Sum(nil))[:16] + "@" + domain
}

// campaignOf maps message IDs to the campaign the console's clustering
// puts them in, computed over the whole export period.
func campaignOf(ctx context.Context, db *store.DB, from, to time.Time) (map[string]string, error) {
	msgs, _, err := db.CampaignMessages(ctx, from, to, 50000)
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, c := range campaigns.Cluster(msgs, nil) {
		for _, id := range c.MessageIDs {
			out[id] = c.ID
		}
	}
	return out, nil
}

func copyRaw(a *archive.Archive, r store.ExportRow, dst string) error {
	rc, _, err := a.Open(r.ArchivePath)
	if err != nil {
		return err
	}
	defer rc.Close()
	f, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return err
	}
	if _, err := io.Copy(f, rc); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	// The sidecar, when the message has one.
	side, err := a.SidecarPath(r.ArchivePath)
	if err != nil {
		return err
	}
	b, err := os.ReadFile(side)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	return os.WriteFile(strings.TrimSuffix(dst, ".eml")+".json", b, 0o640)
}

var dailyCols = []string{"total", "accept", "tag", "quarantine", "reject", "tempfail", "trap"}

func writeDaily(path string, daily map[string]map[string]int) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return err
	}
	w := csv.NewWriter(f)
	_ = w.Write(append([]string{"day"}, dailyCols...))
	days := make([]string, 0, len(daily))
	for d := range daily {
		days = append(days, d)
	}
	slices.Sort(days)
	for _, d := range days {
		row := []string{d}
		for _, c := range dailyCols {
			row = append(row, strconv.Itoa(daily[d][c]))
		}
		_ = w.Write(row)
	}
	w.Flush()
	if err := w.Error(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
