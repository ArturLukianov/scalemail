// Command replay sends a directory of .eml files through SMTP, for corpus
// measurements and lab scenarios.
//
// The label of a file (ham, spam, phishing) is the name of the directory it
// is in. Each message gets an X-Eval-Tag header first, so its record in the
// gateway's store can be joined with the label later; one CSV line per file
// records what the server answered.
//
// The envelope never comes from the file: the sender and every recipient are
// set by flags (lab addresses by default). Corpus mail therefore cannot be
// delivered to, or bounce towards, any real address.
package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/csv"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/textproto"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// TagHeader carries "run=<id>; label=<label>; file=<name>". The prefix of
// the gateway's own headers (X-Scalemail-) is avoided on purpose: the milter
// strips those from incoming mail.
const TagHeader = "X-Eval-Tag"

// maxMessage is above what corpus mail needs and below Postfix's limit.
const maxMessage = 20 << 20

type options struct {
	server      string
	helo        string
	from        string
	to          []string
	startTLS    bool
	caFile      string
	run         string
	rate        float64
	concurrency int
	limit       int
	timeout     time.Duration
	out         string
}

type job struct {
	path, label, name string
}

type result struct {
	job
	tag       string
	sha       string
	size      int
	code      int
	reply     string
	reference string
	start     time.Time
	latency   time.Duration
}

func main() {
	var o options
	var to string
	flag.StringVar(&o.server, "server", "mail.corp.test:25", "SMTP server host:port")
	flag.StringVar(&o.helo, "helo", "", "EHLO name (default: the host name)")
	flag.StringVar(&o.from, "from", "replay@evil.test", "envelope sender for every message; keep it a lab address so bounces stay in the lab")
	flag.StringVar(&to, "to", "alice@corp.test", "envelope recipients for every message, comma separated")
	flag.BoolVar(&o.startTLS, "starttls", false, "require STARTTLS")
	flag.StringVar(&o.caFile, "ca", "", "CA certificate for STARTTLS (default: system roots)")
	flag.StringVar(&o.run, "run", "", "run ID written into the tag header (default: a timestamp)")
	flag.Float64Var(&o.rate, "rate", 0, "messages per second over all connections; 0 means as fast as possible")
	flag.IntVar(&o.concurrency, "concurrency", 4, "parallel SMTP connections")
	flag.IntVar(&o.limit, "limit", 0, "send at most this many files; 0 means all")
	flag.DurationVar(&o.timeout, "timeout", 2*time.Minute, "time limit for one message")
	flag.StringVar(&o.out, "out", "-", "CSV results file, - for standard output")
	flag.Usage = func() {
		fmt.Fprintf(flag.CommandLine.Output(), "usage: replay [flags] DIR...\n\n"+
			"Sends every .eml file below DIR. The label of a file is the name of its\n"+
			"directory (DIR/ham/1.eml is ham).\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()
	o.to = splitList(to)
	if o.run == "" {
		o.run = time.Now().UTC().Format("20060102T150405Z")
	}
	if o.helo == "" {
		o.helo, _ = os.Hostname()
	}
	if flag.NArg() == 0 || len(o.to) == 0 || o.concurrency < 1 {
		flag.Usage()
		os.Exit(2)
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	if err := run(ctx, o, flag.Args()); err != nil {
		fmt.Fprintln(os.Stderr, "replay:", err)
		os.Exit(1)
	}
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

func run(ctx context.Context, o options, dirs []string) error {
	var jobs []job
	for _, d := range dirs {
		js, err := collect(d)
		if err != nil {
			return err
		}
		jobs = append(jobs, js...)
	}
	if o.limit > 0 && len(jobs) > o.limit {
		jobs = jobs[:o.limit]
	}
	if len(jobs) == 0 {
		return errors.New("no .eml files found")
	}

	var tlsCfg *tls.Config
	if o.startTLS {
		host, _, err := net.SplitHostPort(o.server)
		if err != nil {
			return err
		}
		tlsCfg = &tls.Config{ServerName: host, MinVersion: tls.VersionTLS12}
		if o.caFile != "" {
			pem, err := os.ReadFile(o.caFile)
			if err != nil {
				return err
			}
			pool := x509.NewCertPool()
			if !pool.AppendCertsFromPEM(pem) {
				return fmt.Errorf("%s: no certificates", o.caFile)
			}
			tlsCfg.RootCAs = pool
		}
	}

	out := io.Writer(os.Stdout)
	if o.out != "-" {
		f, err := os.Create(o.out)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	w := csv.NewWriter(out)
	_ = w.Write([]string{"tag", "run", "label", "file", "sha256", "size", "code", "reference", "reply", "start", "latency_ms"})

	// A ticker spaces the starts when a rate is set; the workers bound how
	// many messages are in flight.
	var tick <-chan time.Time
	if o.rate > 0 {
		t := time.NewTicker(time.Duration(float64(time.Second) / o.rate))
		defer t.Stop()
		tick = t.C
	}
	queue := make(chan job)
	results := make(chan result)
	var wg sync.WaitGroup
	for range o.concurrency {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := range queue {
				results <- send(ctx, o, tlsCfg, j)
			}
		}()
	}
	go func() {
		defer close(queue)
		for _, j := range jobs {
			if tick != nil {
				select {
				case <-tick:
				case <-ctx.Done():
					return
				}
			}
			select {
			case queue <- j:
			case <-ctx.Done():
				return
			}
		}
	}()
	go func() { wg.Wait(); close(results) }()

	counts := map[string]int{}
	n := 0
	begin := time.Now()
	for r := range results {
		n++
		class := "error"
		switch {
		case r.code >= 200 && r.code < 300:
			class = "accepted"
		case r.code >= 400 && r.code < 500:
			class = "deferred"
		case r.code >= 500:
			class = "rejected"
		}
		counts[class]++
		_ = w.Write([]string{r.tag, o.run, r.label, r.name, r.sha, strconv.Itoa(r.size), strconv.Itoa(r.code),
			r.reference, r.reply, r.start.UTC().Format(time.RFC3339Nano),
			strconv.FormatFloat(float64(r.latency.Microseconds())/1000, 'f', 1, 64)})
		if n%50 == 0 {
			w.Flush()
			fmt.Fprintf(os.Stderr, "replay: %d/%d sent\n", n, len(jobs))
		}
	}
	w.Flush()
	if err := w.Error(); err != nil {
		return err
	}
	fmt.Fprintf(os.Stderr, "replay: run %s: %d messages in %s: %d accepted, %d rejected, %d deferred, %d errors\n",
		o.run, n, time.Since(begin).Round(time.Millisecond), counts["accepted"], counts["rejected"], counts["deferred"], counts["error"])
	return ctx.Err()
}

// collect lists the .eml files below dir in a stable order. The label is the
// name of the directory holding the file.
func collect(dir string) ([]job, error) {
	var jobs []job
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.Type().IsRegular() || !strings.EqualFold(filepath.Ext(path), ".eml") {
			return nil
		}
		jobs = append(jobs, job{path: path, label: labelOf(path), name: filepath.Base(path)})
		return nil
	})
	slices.SortFunc(jobs, func(a, b job) int { return strings.Compare(a.path, b.path) })
	return jobs, err
}

var (
	labelChars = regexp.MustCompile(`[^a-z0-9_-]+`)
	// tagChars keeps the tag header a single plain token per field.
	tagChars = regexp.MustCompile(`[^a-z0-9._-]+`)
)

func labelOf(path string) string {
	l := labelChars.ReplaceAllString(strings.ToLower(filepath.Base(filepath.Dir(path))), "")
	if l == "" {
		return "unknown"
	}
	return l
}

// tagLine is the header line that marks a message of a run.
func tagLine(run, label, name string) string {
	clean := func(s string) string { return tagChars.ReplaceAllString(strings.ToLower(s), "_") }
	return fmt.Sprintf("run=%s; label=%s; file=%s", clean(run), clean(label), clean(name))
}

// prepare puts the tag header in front of the message and makes line ends
// uniform; the SMTP writer turns every LF into CRLF and dot-stuffs.
func prepare(raw []byte, tag string) []byte {
	raw = bytes.ReplaceAll(raw, []byte("\r\n"), []byte("\n"))
	// An mbox "From " line is not a header; leaving it would end the header
	// block for the receiver.
	if bytes.HasPrefix(raw, []byte("From ")) {
		if i := bytes.IndexByte(raw, '\n'); i >= 0 {
			raw = raw[i+1:]
		}
	}
	var b bytes.Buffer
	b.Grow(len(raw) + 128)
	b.WriteString(TagHeader + ": " + tag + "\n")
	b.Write(raw)
	if !bytes.HasSuffix(raw, []byte("\n")) {
		b.WriteByte('\n')
	}
	return b.Bytes()
}

var (
	queuedRe = regexp.MustCompile(`queued as ([0-9A-Za-z]+)`)
	refRe    = regexp.MustCompile(`reference ([0-9A-Z]{26})`)
)

func send(ctx context.Context, o options, tlsCfg *tls.Config, j job) (r result) {
	r = result{job: j, tag: tagLine(o.run, j.label, j.name), start: time.Now()}
	defer func() { r.latency = time.Since(r.start) }()
	raw, err := readBounded(j.path)
	if err != nil {
		r.reply = err.Error()
		return r
	}
	sum := sha256.Sum256(raw)
	r.sha = hex.EncodeToString(sum[:])
	msg := prepare(raw, r.tag)
	r.size = len(msg)

	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	code, reply, err := deliver(ctx, o, tlsCfg, msg)
	r.code, r.reply = code, oneLine(reply)
	if err != nil && (code == 0 || r.reply == "") {
		r.code, r.reply = 0, oneLine(err.Error())
	}
	if m := queuedRe.FindStringSubmatch(reply); m != nil {
		r.reference = m[1]
	} else if m := refRe.FindStringSubmatch(reply); m != nil {
		r.reference = m[1]
	}
	return r
}

func readBounded(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, maxMessage+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > maxMessage {
		return nil, fmt.Errorf("larger than %d bytes, skipped", maxMessage)
	}
	return raw, nil
}

// deliver runs one SMTP transaction and returns the code and text of the
// server's last answer. A small client of its own: it needs the text of the
// final answer (queue ID or rejection reference) and the chosen EHLO name
// before and after STARTTLS, which go-smtp and net/smtp do not both give.
func deliver(ctx context.Context, o options, tlsCfg *tls.Config, msg []byte) (int, string, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", o.server)
	if err != nil {
		return 0, "", err
	}
	if dl, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(dl)
	}
	defer conn.Close()
	tp := textproto.NewConn(conn)
	step := func(want int, format string, args ...any) (int, string, error) {
		if format != "" {
			if err := tp.PrintfLine(format, args...); err != nil {
				return 0, "", err
			}
		}
		return tp.ReadResponse(want)
	}
	if code, text, err := step(220, ""); err != nil {
		return code, text, err
	}
	code, text, err := step(250, "EHLO %s", o.helo)
	if err != nil {
		return code, text, err
	}
	if tlsCfg != nil {
		if !hasExtension(text, "STARTTLS") {
			return 0, "server does not offer STARTTLS", errors.New("no STARTTLS")
		}
		if code, text, err := step(220, "STARTTLS"); err != nil {
			return code, text, err
		}
		tc := tls.Client(conn, tlsCfg)
		if err := tc.HandshakeContext(ctx); err != nil {
			return 0, "", err
		}
		tp = textproto.NewConn(tc)
		if code, text, err = step(250, "EHLO %s", o.helo); err != nil {
			return code, text, err
		}
	}
	params := ""
	if hasExtension(text, "SIZE") {
		params += fmt.Sprintf(" SIZE=%d", len(msg))
	}
	if hasExtension(text, "8BITMIME") {
		params += " BODY=8BITMIME"
	}
	if code, text, err := step(250, "MAIL FROM:<%s>%s", o.from, params); err != nil {
		return code, text, err
	}
	for _, rcpt := range o.to {
		if code, text, err := step(25, "RCPT TO:<%s>", rcpt); err != nil {
			return code, text, err
		}
	}
	if code, text, err := step(354, "DATA"); err != nil {
		return code, text, err
	}
	dw := tp.DotWriter() // LF to CRLF, dot-stuffing, the final "."
	if _, err := dw.Write(msg); err != nil {
		return 0, "", err
	}
	if err := dw.Close(); err != nil {
		return 0, "", err
	}
	code, text, err = tp.ReadResponse(250)
	if err == nil {
		_, _, _ = step(221, "QUIT")
	}
	return code, text, err
}

// hasExtension reports whether an EHLO answer lists the extension.
func hasExtension(ehlo, ext string) bool {
	for _, line := range strings.Split(ehlo, "\n") {
		f := strings.Fields(line)
		if len(f) > 0 && strings.EqualFold(f[0], ext) {
			return true
		}
	}
	return false
}

func oneLine(s string) string {
	s = strings.Join(strings.Fields(s), " ")
	if len(s) > 300 {
		s = s[:300]
	}
	return s
}
