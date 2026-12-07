// Command replay runs archived mail (the honeypot corpus) through the
// gateway pipeline again, offline, with another configuration: a different
// LLM backend, model or gate. Nothing is delivered and nothing is written to
// a gateway database; the results go to a directory:
//
//	results.jsonl  per message: the original verdict, the replayed one, the
//	               rules of both, the model's verdict, tokens, cost, latency
//	summary.md     disposition matrix (original x replay), rules that fired
//	               more or less often, model verdict agreement, and tokens,
//	               cost and latency per model
//
// Input: a directory of <id>.eml files, each with the sidecar <id>.json the
// archive writes (envelope, receive time, original verdict, annotations and
// findings). An export's messages.jsonl (eval/collect) can stand in for
// missing sidecars, with the envelope only.
//
// What cannot be repeated offline, and what replay does instead:
//
//   - SPF, DKIM and DMARC depend on DNS at receive time. By default the auth
//     plugin is not run and the recorded auth.* annotations and AUTH-*
//     findings are put back; -requery-auth runs it against today's DNS.
//   - Domain age, indicator feeds, the blocklist and page fetches change
//     over time. By default those plugins are not run and their recorded
//     annotations and DOMAIN-, IOC-, BLOCK- and PAGE- findings are put back;
//     -rerun-network runs domain age, feeds and blocklist again (the
//     blocklist then has no entries). Pages are never fetched unless
//     -pagecheck is given as well.
//   - The reports and dkim-sign plugins are never run (they store reports
//     or sign outgoing mail).
//   - Everything else (extractors, normalizer, heuristics, trust, the LLM)
//     runs as configured. -llm-config runs the LLM plugin in this process
//     with that plugin-llm configuration instead of dialling the gateway
//     config's gRPC address.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"time"

	"scalemail/internal/archive"
	"scalemail/internal/config"
	"scalemail/internal/core"
	"scalemail/internal/pipeline"
	"scalemail/internal/pluginrpc"
	"scalemail/internal/plugins"
	"scalemail/internal/plugins/llm"

	_ "scalemail/internal/plugins/auth"
	_ "scalemail/internal/plugins/blocklist"
	_ "scalemail/internal/plugins/domainage"
	_ "scalemail/internal/plugins/extract"
	_ "scalemail/internal/plugins/heuristics"
	_ "scalemail/internal/plugins/ioc"
	_ "scalemail/internal/plugins/normalize"
	_ "scalemail/internal/plugins/trust"
)

type options struct {
	dir, export, config, llmConfig, out  string
	requeryAuth, rerunNetwork, pagecheck bool
	limit                                int
	timeout                              time.Duration
}

func main() {
	var o options
	flag.StringVar(&o.dir, "archive", "", "directory of archived .eml files with their .json sidecars (searched recursively)")
	flag.StringVar(&o.export, "export", "", "optional messages.jsonl of eval/collect, for messages without a sidecar")
	flag.StringVar(&o.config, "config", "", "gateway configuration to replay with")
	flag.StringVar(&o.llmConfig, "llm-config", "", "plugin-llm configuration: run the llm plugin in-process instead of over gRPC")
	flag.StringVar(&o.out, "out", "", "output directory (created)")
	flag.BoolVar(&o.requeryAuth, "requery-auth", false, "run SPF/DKIM/DMARC against today's DNS instead of reusing the recorded results")
	flag.BoolVar(&o.rerunNetwork, "rerun-network", false, "run domain age, feeds and blocklist again instead of reusing their recorded findings")
	flag.BoolVar(&o.pagecheck, "pagecheck", false, "with -rerun-network: fetch the linked pages again (contacts attacker hosts today)")
	flag.IntVar(&o.limit, "limit", 0, "replay at most this many messages (0: all)")
	flag.DurationVar(&o.timeout, "timeout", time.Minute, "pipeline timeout per message")
	flag.Parse()
	if o.dir == "" || o.config == "" || o.out == "" {
		fmt.Fprintln(os.Stderr, "replay: -archive, -config and -out are required")
		flag.Usage()
		os.Exit(2)
	}
	n, err := run(context.Background(), o, slog.New(slog.NewTextHandler(os.Stderr, &slog.HandlerOptions{Level: slog.LevelWarn})))
	if err != nil {
		fmt.Fprintln(os.Stderr, "replay:", err)
		os.Exit(1)
	}
	fmt.Printf("replay: %d messages, results in %s\n", n, o.out)
}

// family is a group of findings and annotations a plugin produced that
// replay can put back from the record instead of running the plugin.
type family struct {
	builtins []string // plugin IDs it covers
	rules    []string // rule ID prefixes
	ann      []string // annotation prefixes
}

var (
	authFamily    = family{builtins: []string{"auth"}, rules: []string{"AUTH-"}, ann: []string{"auth."}}
	networkFamily = family{builtins: []string{"domain-age", "ioc", "blocklist"}, rules: []string{"DOMAIN-", "IOC-", "BLOCK-"}, ann: []string{"domain.", "ioc.", "blocklist."}}
	pageFamily    = family{rules: []string{"PAGE-"}, ann: []string{"page."}}
)

func (f family) hasRule(id string) bool { return hasPrefix(id, f.rules) }
func (f family) hasAnn(k string) bool   { return hasPrefix(k, f.ann) }

func hasPrefix(s string, ps []string) bool {
	for _, p := range ps {
		if strings.HasPrefix(s, p) {
			return true
		}
	}
	return false
}

// neverRun are plugins with side effects or no meaning offline.
var neverRun = []string{"reports", "dkim-sign", "debug-header"}

func isPagecheck(pc config.Plugin) bool {
	return pc.Name == "pagecheck" || strings.Contains(pc.Address, "pagecheck") || pc.Builtin == "pagecheck"
}

type replayer struct {
	engine  *pipeline.Engine
	reuse   []family
	skipped []string // configured plugins not run
	closers []io.Closer
}

func newReplayer(ctx context.Context, cfg *config.Config, o options, log *slog.Logger) (*replayer, error) {
	r := &replayer{}
	if !o.requeryAuth {
		r.reuse = append(r.reuse, authFamily)
	}
	if !o.rerunNetwork {
		r.reuse = append(r.reuse, networkFamily)
	}
	if !o.rerunNetwork || !o.pagecheck {
		r.reuse = append(r.reuse, pageFamily)
	}
	var loaded []pipeline.Plugin
	for _, pc := range cfg.Plugins {
		if !pc.IsEnabled() {
			continue
		}
		reused := false
		for _, f := range r.reuse {
			if slices.Contains(f.builtins, pc.Builtin) || (isPagecheck(pc) && len(f.builtins) == 0) {
				reused = true
			}
		}
		if reused || slices.Contains(neverRun, pc.Builtin) {
			r.skipped = append(r.skipped, pc.Name)
			continue
		}
		var (
			p   core.Plugin
			err error
		)
		switch {
		case pc.Type == "grpc" && pc.Name == "llm" && o.llmConfig != "":
			lc, lerr := llm.LoadConfig(o.llmConfig)
			if lerr != nil {
				return nil, lerr
			}
			p, err = llm.New(lc, log)
		case pc.Type == "builtin":
			p, err = plugins.New(pc.Builtin, pc.DecodeSettings)
		case pc.Type == "grpc":
			dctx, cancel := context.WithTimeout(ctx, 10*time.Second)
			p, err = pluginrpc.Dial(dctx, pc.Address)
			cancel()
		}
		if err != nil {
			return nil, fmt.Errorf("plugin %s: %w", pc.Name, err)
		}
		if c, ok := p.(io.Closer); ok {
			r.closers = append(r.closers, c)
		}
		loaded = append(loaded, pipeline.Plugin{Config: pc, Plugin: p})
	}
	pol := cfg.Policy
	pol.TrapRecipients = nil // the recorded trap flag is put back instead
	e, err := pipeline.New(pol, loaded, log)
	if err != nil {
		return nil, err
	}
	org := cfg.Context
	e.SetOrgSource(func() *core.OrgContext { return &org })
	r.engine = e
	return r, nil
}

func (r *replayer) Close() {
	for _, c := range r.closers {
		_ = c.Close()
	}
}

// Result is one line of results.jsonl.
type Result struct {
	ID       string    `json:"id"`
	File     string    `json:"file"`
	Received time.Time `json:"received_at"`
	Trap     bool      `json:"trap"`
	Original Outcome   `json:"original"`
	Replay   Outcome   `json:"replay"`
	Reused   []string  `json:"reused"` // recorded findings put back, by rule
	NoRecord bool      `json:"no_record,omitempty"`
	Error    string    `json:"error,omitempty"`
}

type Outcome struct {
	Disposition string   `json:"disposition"`
	Score       int      `json:"score"`
	Rules       []string `json:"rules"`
	LLMVerdict  string   `json:"llm_verdict,omitempty"`
	LLMModel    string   `json:"llm_model,omitempty"`
	TokensIn    float64  `json:"tokens_in,omitempty"`
	TokensOut   float64  `json:"tokens_out,omitempty"`
	CostUSD     float64  `json:"cost_usd,omitempty"`
	LatencyMs   float64  `json:"latency_ms,omitempty"`
	LLMSkipped  string   `json:"llm_skipped,omitempty"`
}

// exportRecord is the part of an eval/collect line replay can use.
type exportRecord struct {
	ID          string    `json:"id"`
	ReceivedAt  time.Time `json:"received_at"`
	Direction   string    `json:"direction"`
	ClientIP    string    `json:"client_ip"`
	Helo        string    `json:"helo"`
	MailFrom    string    `json:"mail_from"`
	Recipients  []string  `json:"recipients"`
	Disposition string    `json:"disposition"`
	Score       int       `json:"score"`
	Trap        bool      `json:"trap"`
	Rules       []struct {
		ID    string `json:"id"`
		Score int    `json:"score"`
	} `json:"rules"`
}

func loadExport(path string) (map[string]exportRecord, error) {
	out := map[string]exportRecord{}
	if path == "" {
		return out, nil
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 16<<20)
	for sc.Scan() {
		var r exportRecord
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		out[r.ID] = r
	}
	return out, sc.Err()
}

// sidecarFromExport turns an export line into a sidecar with the envelope
// and the verdict, but no annotations or finding details: nothing can be
// put back for such a message beyond its rule IDs.
func sidecarFromExport(e exportRecord) *archive.Sidecar {
	s := &archive.Sidecar{ID: e.ID, ReceivedAt: e.ReceivedAt, Direction: e.Direction, Disposition: e.Disposition, Score: e.Score,
		Envelope: archive.Envelope{ClientIP: e.ClientIP, Helo: e.Helo, MailFrom: e.MailFrom, RcptTo: e.Recipients}}
	if e.Trap {
		s.Annotations = map[string]string{pipeline.TrapAnnotation: "true"}
	}
	for _, r := range e.Rules {
		s.Findings = append(s.Findings, archive.Finding{RuleID: r.ID, Score: r.Score})
	}
	return s
}

func run(ctx context.Context, o options, log *slog.Logger) (int, error) {
	cfg, err := config.Load(o.config)
	if err != nil {
		return 0, err
	}
	exp, err := loadExport(o.export)
	if err != nil {
		return 0, err
	}
	rp, err := newReplayer(ctx, cfg, o, log)
	if err != nil {
		return 0, err
	}
	defer rp.Close()
	if err := os.Mkdir(o.out, 0o750); err != nil {
		return 0, err
	}
	var files []string
	err = filepath.WalkDir(o.dir, func(p string, d fs.DirEntry, err error) error {
		if err == nil && !d.IsDir() && strings.HasSuffix(p, ".eml") {
			files = append(files, p)
		}
		return err
	})
	if err != nil {
		return 0, err
	}
	sort.Strings(files)
	if o.limit > 0 && len(files) > o.limit {
		files = files[:o.limit]
	}
	f, err := os.OpenFile(filepath.Join(o.out, "results.jsonl"), os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o640)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	var all []Result
	for _, p := range files {
		res := rp.replay(ctx, p, exp, o.timeout)
		all = append(all, res)
		if err := enc.Encode(res); err != nil {
			return len(all), err
		}
	}
	return len(all), os.WriteFile(filepath.Join(o.out, "summary.md"), []byte(summarize(all, rp.skipped, o)), 0o640)
}

func (r *replayer) replay(ctx context.Context, path string, exp map[string]exportRecord, timeout time.Duration) Result {
	id := strings.TrimSuffix(filepath.Base(path), ".eml")
	res := Result{ID: id, File: path, Reused: []string{}}
	raw, err := os.ReadFile(path)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	sc, err := archive.ReadSidecar(path)
	if err != nil {
		if e, ok := exp[id]; ok {
			sc = sidecarFromExport(e)
		} else {
			res.NoRecord = true
			sc = &archive.Sidecar{ID: id, Direction: "inbound"}
		}
	}
	res.Received = sc.ReceivedAt
	res.Trap = sc.Annotations[pipeline.TrapAnnotation] == "true"
	res.Original = Outcome{Disposition: sc.Disposition, Score: sc.Score, Rules: []string{},
		LLMVerdict: sc.Annotations["llm.verdict"], LLMModel: sc.Annotations["llm.model"]}
	for _, f := range sc.Findings {
		if f.Score > 0 && !slices.Contains(res.Original.Rules, f.RuleID) {
			res.Original.Rules = append(res.Original.Rules, f.RuleID)
		}
	}
	slices.Sort(res.Original.Rules)

	m := &core.Message{
		ID: id, ReceivedAt: sc.ReceivedAt, Raw: raw, Annotations: map[string]string{},
		Envelope: core.Envelope{ClientIP: sc.Envelope.ClientIP, ClientHostname: sc.Envelope.ClientHostname, Helo: sc.Envelope.Helo,
			MailFrom: sc.Envelope.MailFrom, RcptTo: sc.Envelope.RcptTo, TLS: sc.Envelope.TLS, TLSVersion: sc.Envelope.TLSVersion,
			AuthUser: sc.Envelope.AuthUser},
	}
	if sc.Direction == "outbound" {
		m.Direction = core.Outbound
	} else {
		m.Direction = core.Inbound
	}
	// Put back what is not run: the annotations and findings of the reused
	// families, and the trap flag, before any plugin runs, so gates and
	// later plugins see them as they did.
	for k, v := range sc.Annotations {
		if k == pipeline.TrapAnnotation {
			m.Annotations[k] = v
			continue
		}
		for _, fam := range r.reuse {
			if fam.hasAnn(k) {
				m.Annotations[k] = v
			}
		}
	}
	for _, f := range sc.Findings {
		for _, fam := range r.reuse {
			if fam.hasRule(f.RuleID) {
				cf := f.CoreFinding()
				m.Findings = append(m.Findings, cf)
				m.Score += cf.EffectiveScore()
				res.Reused = append(res.Reused, f.RuleID)
				break
			}
		}
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	out := r.engine.Process(cctx, m)
	res.Replay = Outcome{Disposition: out.Verdict.Disposition.String(), Score: out.Verdict.Score, Rules: []string{},
		LLMVerdict: out.Message.Annotations["llm.verdict"], LLMModel: out.Message.Annotations["llm.model"],
		LLMSkipped: out.Message.Annotations["llm.skipped"]}
	for _, f := range out.Message.Findings {
		if f.EffectiveScore() > 0 && !slices.Contains(res.Replay.Rules, f.RuleID) {
			res.Replay.Rules = append(res.Replay.Rules, f.RuleID)
		}
	}
	slices.Sort(res.Replay.Rules)
	for _, run := range out.Runs {
		if run.Plugin != "llm" {
			continue
		}
		res.Replay.TokensIn, res.Replay.TokensOut = run.Metrics["tokens_in"], run.Metrics["tokens_out"]
		res.Replay.CostUSD, res.Replay.LatencyMs = run.Metrics["cost_usd"], run.Metrics["latency_ms"]
		if run.Error != "" {
			res.Error = "llm: " + run.Error
		}
	}
	return res
}

var dispOrder = []string{"accept", "tag", "quarantine", "reject", "tempfail", ""}

func summarize(all []Result, skipped []string, o options) string {
	var b strings.Builder
	fmt.Fprintf(&b, "# Replay of %d messages\n\n", len(all))
	fmt.Fprintf(&b, "Configuration: `%s`", o.config)
	if o.llmConfig != "" {
		fmt.Fprintf(&b, ", LLM in-process from `%s`", o.llmConfig)
	}
	fmt.Fprintf(&b, ". Not run (recorded results reused or no meaning offline): %s.\n", strings.Join(orNone(skipped), ", "))
	fmt.Fprintf(&b, "Auth: %s. Domain age, feeds, blocklist: %s. Page check: %s.\n\n",
		pick(o.requeryAuth, "queried again today", "recorded results"),
		pick(o.rerunNetwork, "run again today", "recorded results"),
		pick(o.rerunNetwork && o.pagecheck, "pages fetched again today", "recorded results"))

	noRec, errs := 0, 0
	matrix := map[[2]string]int{}
	for _, r := range all {
		if r.NoRecord {
			noRec++
		}
		if r.Error != "" {
			errs++
		}
		matrix[[2]string{r.Original.Disposition, r.Replay.Disposition}]++
	}
	if noRec > 0 || errs > 0 {
		fmt.Fprintf(&b, "%d messages had no sidecar or export line (original shown as empty); %d had an error (see results.jsonl).\n\n", noRec, errs)
	}

	b.WriteString("## Disposition, original (rows) by replay (columns)\n\n| |")
	for _, d := range dispOrder[:5] {
		fmt.Fprintf(&b, " %s |", d)
	}
	b.WriteString("\n|---|---|---|---|---|---|\n")
	same := 0
	for _, od := range dispOrder {
		row, any := "", false
		for _, rd := range dispOrder[:5] {
			n := matrix[[2]string{od, rd}]
			any = any || n > 0
			row += fmt.Sprintf(" %d |", n)
			if od == rd {
				same += n
			}
		}
		if any {
			name := od
			if name == "" {
				name = "(no record)"
			}
			fmt.Fprintf(&b, "| %s |%s\n", name, row)
		}
	}
	if len(all) > 0 {
		fmt.Fprintf(&b, "\nSame disposition: %d of %d (%.1f%%).\n", same, len(all), 100*float64(same)/float64(len(all)))
	}

	b.WriteString("\n## Rules that fired a different number of times\n\n| Rule | Original | Replay | Difference |\n|---|---|---|---|\n")
	orig, repl := map[string]int{}, map[string]int{}
	for _, r := range all {
		for _, id := range r.Original.Rules {
			orig[id]++
		}
		for _, id := range r.Replay.Rules {
			repl[id]++
		}
	}
	var ids []string
	for id := range orig {
		ids = append(ids, id)
	}
	for id := range repl {
		if _, ok := orig[id]; !ok {
			ids = append(ids, id)
		}
	}
	sort.Strings(ids)
	for _, id := range ids {
		if orig[id] != repl[id] {
			fmt.Fprintf(&b, "| %s | %d | %d | %+d |\n", id, orig[id], repl[id], repl[id]-orig[id])
		}
	}

	b.WriteString("\n## Model verdicts\n\n")
	asked, agree := 0, 0
	conf := map[[2]string]int{}
	for _, r := range all {
		if r.Original.LLMVerdict == "" || r.Replay.LLMVerdict == "" {
			continue
		}
		asked++
		conf[[2]string{r.Original.LLMVerdict, r.Replay.LLMVerdict}]++
		if r.Original.LLMVerdict == r.Replay.LLMVerdict {
			agree++
		}
	}
	if asked == 0 {
		b.WriteString("No message has a model verdict in both runs.\n")
	} else {
		fmt.Fprintf(&b, "Asked in both runs: %d; same verdict: %d (%.1f%%).\n\n| Original | Replay | Messages |\n|---|---|---|\n", asked, agree, 100*float64(agree)/float64(asked))
		var keys [][2]string
		for k := range conf {
			keys = append(keys, k)
		}
		sort.Slice(keys, func(i, j int) bool { return keys[i][0]+keys[i][1] < keys[j][0]+keys[j][1] })
		for _, k := range keys {
			fmt.Fprintf(&b, "| %s | %s | %d |\n", k[0], k[1], conf[k])
		}
	}

	b.WriteString("\n## Cost per model (replay)\n\n| Model | Calls | Tokens in | Tokens out | Cost USD | Mean latency ms |\n|---|---|---|---|---|---|\n")
	type agg struct {
		n                  int
		in, out, cost, lat float64
	}
	per := map[string]*agg{}
	for _, r := range all {
		if r.Replay.LLMModel == "" {
			continue
		}
		a := per[r.Replay.LLMModel]
		if a == nil {
			a = &agg{}
			per[r.Replay.LLMModel] = a
		}
		a.n++
		a.in += r.Replay.TokensIn
		a.out += r.Replay.TokensOut
		a.cost += r.Replay.CostUSD
		a.lat += r.Replay.LatencyMs
	}
	models := make([]string, 0, len(per))
	for k := range per {
		models = append(models, k)
	}
	sort.Strings(models)
	for _, k := range models {
		a := per[k]
		fmt.Fprintf(&b, "| %s | %d | %.0f | %.0f | %.4f | %.0f |\n", k, a.n, a.in, a.out, a.cost, a.lat/float64(a.n))
	}
	return b.String()
}

func pick(c bool, yes, no string) string {
	if c {
		return yes
	}
	return no
}

func orNone(s []string) []string {
	if len(s) == 0 {
		return []string{"none"}
	}
	return s
}
