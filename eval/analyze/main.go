// Command analyze turns one eval/run.sh run directory into tables and
// charts: detection quality at the tag and quarantine thresholds,
// per-stage contribution, rules by label, latency percentiles, LLM usage
// and cost, and the SpamAssassin baseline. It reads the gateway databases
// copied out of the lab, the replay CSVs and the baseline CSV, and writes
// CSV, SVG and report.md into the same directory.
//
// Only aggregate numbers are written: no subjects, addresses or other text
// from the corpus messages.
package main

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/glebarez/sqlite"
	"gorm.io/gorm"
	"gorm.io/gorm/logger"
)

// knownConfigs in report order, with what each one is.
var knownConfigs = []struct{ name, desc string }{
	{"static", "extractors, normalizer, heuristics (no auth, no feeds, no LLM)"},
	{"feeds", "static + IoC plugin with the lab's local list"},
	{"llm-local", "feeds + LLM (local model) for messages scoring 3 to 19, the lab policy"},
	{"llm-local-all", "feeds + LLM (local model) for every message below 20: shows the model's own reach, not the deployed policy"},
	{"llm-api", "feeds + LLM (DeepSeek API) for messages scoring 3 to 19"},
}

var labels = []string{"ham", "spam", "phishing"}

func positive(label string) bool { return label == "spam" || label == "phishing" }

type options struct {
	dir             string
	tag, quarantine int
}

func main() {
	var o options
	flag.StringVar(&o.dir, "dir", "", "run directory written by eval/run.sh")
	flag.IntVar(&o.tag, "tag", 5, "tag threshold of the gateway policy")
	flag.IntVar(&o.quarantine, "quarantine", 10, "quarantine threshold of the gateway policy")
	flag.Parse()
	if o.dir == "" {
		flag.Usage()
		os.Exit(2)
	}
	if err := run(o); err != nil {
		fmt.Fprintln(os.Stderr, "analyze:", err)
		os.Exit(1)
	}
}

// msg is one replayed message as the gateway recorded it.
type msg struct {
	file, label  string
	score        int
	disposition  string
	processingMs float64
	smtpMs       float64
	code         int
	findings     []finding
	runs         []pluginRun
	model        string
}

type finding struct {
	rule, plugin string
	score        int
}

type pluginRun struct {
	plugin     string
	durationMs float64
	skipped    string
	err        string
	score      int
	metrics    map[string]float64
}

// result is one configuration's messages.
type result struct {
	config  string
	desc    string
	msgs    []*msg
	sent    int
	missing int
}

func run(o options) error {
	var results []*result
	for _, kc := range knownConfigs {
		db := filepath.Join(o.dir, kc.name+".db")
		if _, err := os.Stat(db); err != nil {
			continue
		}
		r, err := load(db, filepath.Join(o.dir, "replay-"+kc.name+".csv"))
		if err != nil {
			return fmt.Errorf("%s: %w", kc.name, err)
		}
		r.config, r.desc = kc.name, kc.desc
		results = append(results, r)
	}
	sa, err := loadSpamAssassin(filepath.Join(o.dir, "spamassassin.csv"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if len(results) == 0 && sa == nil {
		return errors.New("no results in " + o.dir)
	}

	det := detection(o, results, sa)
	if err := writeCSV(filepath.Join(o.dir, "detection.csv"), det); err != nil {
		return err
	}
	stg := stages(o, results)
	if err := writeCSV(filepath.Join(o.dir, "stages.csv"), stg); err != nil {
		return err
	}
	if err := writeCSV(filepath.Join(o.dir, "rules.csv"), rules(results)); err != nil {
		return err
	}
	lat := latency(results, sa)
	if err := writeCSV(filepath.Join(o.dir, "latency.csv"), lat); err != nil {
		return err
	}
	llm := llmUsage(results)
	if err := writeCSV(filepath.Join(o.dir, "llm.csv"), llm); err != nil {
		return err
	}
	if sa != nil {
		if err := writeCSV(filepath.Join(o.dir, "spamassassin-rules.csv"), saRules(sa)); err != nil {
			return err
		}
	}
	if err := os.WriteFile(filepath.Join(o.dir, "detection.svg"), []byte(detectionSVG(det)), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(o.dir, "stages.svg"), []byte(stagesSVG(stg)), 0o644); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(o.dir, "latency.svg"), []byte(latencySVG(lat)), 0o644); err != nil {
		return err
	}
	return report(o, results, sa, det, stg, lat, llm)
}

// --- loading ------------------------------------------------------------

type replayRow struct {
	label  string
	code   int
	smtpMs float64
}

func readCSV(path string) ([]map[string]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	cr := csv.NewReader(f)
	cr.FieldsPerRecord = -1
	head, err := cr.Read()
	if err != nil {
		return nil, err
	}
	var rows []map[string]string
	for {
		rec, err := cr.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		m := map[string]string{}
		for i, h := range head {
			if i < len(rec) {
				m[h] = rec[i]
			}
		}
		rows = append(rows, m)
	}
	return rows, nil
}

func load(dbPath, replayPath string) (*result, error) {
	rows, err := readCSV(replayPath)
	if err != nil {
		return nil, err
	}
	replay := map[string]replayRow{}
	for _, r := range rows {
		code, _ := strconv.Atoi(r["code"])
		ms, _ := strconv.ParseFloat(r["latency_ms"], 64)
		replay[strings.ToLower(r["file"])] = replayRow{label: r["label"], code: code, smtpMs: ms}
	}

	db, err := gorm.Open(sqlite.Open("file:"+dbPath+"?mode=ro"), &gorm.Config{Logger: logger.Discard})
	if err != nil {
		return nil, err
	}
	sqlDB, _ := db.DB()
	defer sqlDB.Close()

	var mrows []struct {
		ID           string
		Headers      string
		Score        int
		Disposition  string
		ProcessingMs float64
		Annotations  string
	}
	if err := db.Raw(`SELECT id, headers, score, disposition, processing_ms, annotations FROM messages`).Scan(&mrows).Error; err != nil {
		return nil, err
	}
	byID := map[string]*msg{}
	res := &result{sent: len(replay)}
	seen := map[string]bool{}
	for _, mr := range mrows {
		tag := evalTag(mr.Headers)
		if tag == nil {
			continue
		}
		file := tag["file"]
		rr, ok := replay[file]
		if !ok || seen[file] {
			continue
		}
		seen[file] = true
		m := &msg{file: file, label: rr.label, score: mr.Score, disposition: mr.Disposition,
			processingMs: mr.ProcessingMs, smtpMs: rr.smtpMs, code: rr.code}
		var ann map[string]string
		_ = json.Unmarshal([]byte(mr.Annotations), &ann)
		m.model = ann["llm.model"]
		byID[mr.ID] = m
		res.msgs = append(res.msgs, m)
	}
	res.missing = res.sent - len(res.msgs)

	var frows []struct {
		MessageID, RuleID, Plugin string
		Score                     int
	}
	if err := db.Raw(`SELECT message_id, rule_id, plugin, score FROM findings`).Scan(&frows).Error; err != nil {
		return nil, err
	}
	for _, f := range frows {
		if m := byID[f.MessageID]; m != nil {
			m.findings = append(m.findings, finding{rule: f.RuleID, plugin: f.Plugin, score: f.Score})
		}
	}
	var rrows []struct {
		ID         uint
		MessageID  string
		Plugin     string
		DurationMs float64
		Skipped    string
		Error      string
		Score      int
	}
	if err := db.Raw(`SELECT id, message_id, plugin, duration_ms, skipped, error, score FROM plugin_runs`).Scan(&rrows).Error; err != nil {
		return nil, err
	}
	var metrics []struct {
		RunID uint
		Name  string
		Value float64
	}
	if err := db.Raw(`SELECT run_id, name, value FROM run_metrics`).Scan(&metrics).Error; err != nil {
		return nil, err
	}
	mByRun := map[uint]map[string]float64{}
	for _, mt := range metrics {
		if mByRun[mt.RunID] == nil {
			mByRun[mt.RunID] = map[string]float64{}
		}
		mByRun[mt.RunID][mt.Name] = mt.Value
	}
	for _, r := range rrows {
		if m := byID[r.MessageID]; m != nil {
			m.runs = append(m.runs, pluginRun{plugin: r.Plugin, durationMs: r.DurationMs, skipped: r.Skipped,
				err: r.Error, score: r.Score, metrics: mByRun[r.ID]})
		}
	}
	return res, nil
}

// evalTag finds the X-Eval-Tag header that cmd/replay put first and splits
// it into its fields.
func evalTag(headersJSON string) map[string]string {
	var hs []struct{ Name, Value string }
	if json.Unmarshal([]byte(headersJSON), &hs) != nil {
		return nil
	}
	for _, h := range hs {
		if !strings.EqualFold(h.Name, "X-Eval-Tag") {
			continue
		}
		out := map[string]string{}
		for _, part := range strings.Split(h.Value, ";") {
			k, v, ok := strings.Cut(strings.TrimSpace(part), "=")
			if ok {
				out[k] = v
			}
		}
		return out
	}
	return nil
}

type saMsg struct {
	label, file string
	score       float64
	required    float64
	ok          bool
	rules       []string
	ms          float64
}

func loadSpamAssassin(path string) ([]saMsg, error) {
	rows, err := readCSV(path)
	if err != nil {
		return nil, err
	}
	var out []saMsg
	for _, r := range rows {
		s := saMsg{label: r["label"], file: r["file"]}
		var e1, e2 error
		s.score, e1 = strconv.ParseFloat(r["score"], 64)
		s.required, e2 = strconv.ParseFloat(r["required"], 64)
		s.ok = e1 == nil && e2 == nil
		s.ms, _ = strconv.ParseFloat(r["ms"], 64)
		for _, x := range strings.Fields(r["rules"]) {
			if x != "none" {
				s.rules = append(s.rules, x)
			}
		}
		out = append(out, s)
	}
	return out, nil
}

// --- tables -------------------------------------------------------------

type table struct {
	head []string
	rows [][]string
}

func writeCSV(path string, t table) error {
	f, err := os.Create(path)
	if err != nil {
		return err
	}
	defer f.Close()
	w := csv.NewWriter(f)
	_ = w.Write(t.head)
	_ = w.WriteAll(t.rows)
	return w.Error()
}

func pct(a, b int) string {
	if b == 0 {
		return ""
	}
	return strconv.FormatFloat(float64(a)/float64(b), 'f', 3, 64)
}

func ff(v float64, prec int) string { return strconv.FormatFloat(v, 'f', prec, 64) }

type counts struct{ tp, fp, fn, tn, posSpam, posPhish, hitSpam, hitPhish int }

func (c *counts) add(label string, flagged bool) {
	switch {
	case positive(label) && flagged:
		c.tp++
	case positive(label):
		c.fn++
	case flagged:
		c.fp++
	default:
		c.tn++
	}
	switch label {
	case "spam":
		c.posSpam++
		if flagged {
			c.hitSpam++
		}
	case "phishing":
		c.posPhish++
		if flagged {
			c.hitPhish++
		}
	}
}

func (c counts) row(system, threshold string, nHam, nSpam, nPhish, missing int) []string {
	return []string{system, threshold, strconv.Itoa(nHam), strconv.Itoa(nSpam), strconv.Itoa(nPhish), strconv.Itoa(missing),
		strconv.Itoa(c.tp), strconv.Itoa(c.fp), strconv.Itoa(c.fn), strconv.Itoa(c.tn),
		pct(c.tp, c.tp+c.fp), pct(c.tp, c.tp+c.fn), pct(c.fp, c.fp+c.tn),
		pct(c.hitSpam, c.posSpam), pct(c.hitPhish, c.posPhish)}
}

func labelCounts(ls []string) (h, s, p int) {
	for _, l := range ls {
		switch l {
		case "ham":
			h++
		case "spam":
			s++
		case "phishing":
			p++
		}
	}
	return
}

func detection(o options, results []*result, sa []saMsg) table {
	t := table{head: []string{"system", "threshold", "ham", "spam", "phishing", "missing", "tp", "fp", "fn", "tn",
		"precision", "recall", "fpr", "recall_spam", "recall_phishing"}}
	for _, r := range results {
		var ls []string
		var atTag, atQ counts
		for _, m := range r.msgs {
			ls = append(ls, m.label)
			atTag.add(m.label, m.disposition != "accept")
			atQ.add(m.label, m.disposition == "quarantine" || m.disposition == "reject")
		}
		h, s, p := labelCounts(ls)
		t.rows = append(t.rows, atTag.row(r.config, fmt.Sprintf("tag (score >= %d)", o.tag), h, s, p, r.missing))
		t.rows = append(t.rows, atQ.row(r.config, fmt.Sprintf("quarantine (score >= %d)", o.quarantine), h, s, p, r.missing))
	}
	if sa != nil {
		var ls []string
		var c counts
		missing := 0
		req := 0.0
		for _, m := range sa {
			if !m.ok {
				missing++
				continue
			}
			ls = append(ls, m.label)
			c.add(m.label, m.score >= m.required)
			req = m.required
		}
		h, s, p := labelCounts(ls)
		t.rows = append(t.rows, c.row("spamassassin", fmt.Sprintf("required_score %.1f", req), h, s, p, missing))
	}
	return t
}

// family of a rule ID: the part before the first dash.
func family(rule string) string {
	f, _, _ := strings.Cut(rule, "-")
	return f
}

// stages: which rule family fired on which label, and for how many flagged
// messages a family was decisive (without its plugin's score the message
// would have stayed below the tag threshold).
func stages(o options, results []*result) table {
	t := table{head: []string{"config", "family", "fired_ham", "fired_spam", "fired_phishing",
		"decisive_tp", "decisive_fp", "flagged_tp", "flagged_fp"}}
	for _, r := range results {
		type agg struct {
			fired        map[string]int
			decTP, decFP int
		}
		fams := map[string]*agg{}
		get := func(f string) *agg {
			if fams[f] == nil {
				fams[f] = &agg{fired: map[string]int{}}
			}
			return fams[f]
		}
		flaggedTP, flaggedFP := 0, 0
		for _, m := range r.msgs {
			flagged := m.disposition != "accept"
			if flagged && positive(m.label) {
				flaggedTP++
			} else if flagged {
				flaggedFP++
			}
			// The score each family added, from the runs of the plugins
			// whose findings carry that family (a run's score is after
			// max_score, so it is what the plugin really added).
			pluginFam := map[string]string{}
			firedFam := map[string]bool{}
			for _, f := range m.findings {
				pluginFam[f.plugin] = family(f.rule)
				firedFam[family(f.rule)] = true
			}
			famScore := map[string]int{}
			for _, ru := range m.runs {
				if fam, ok := pluginFam[ru.plugin]; ok {
					famScore[fam] += ru.score
				}
			}
			for fam := range firedFam {
				a := get(fam)
				a.fired[m.label]++
				if flagged && famScore[fam] > 0 && m.score-famScore[fam] < o.tag {
					if positive(m.label) {
						a.decTP++
					} else {
						a.decFP++
					}
				}
			}
		}
		names := make([]string, 0, len(fams))
		for f := range fams {
			names = append(names, f)
		}
		slices.Sort(names)
		for _, f := range names {
			a := fams[f]
			t.rows = append(t.rows, []string{r.config, f, strconv.Itoa(a.fired["ham"]), strconv.Itoa(a.fired["spam"]),
				strconv.Itoa(a.fired["phishing"]), strconv.Itoa(a.decTP), strconv.Itoa(a.decFP),
				strconv.Itoa(flaggedTP), strconv.Itoa(flaggedFP)})
		}
	}
	return t
}

func rules(results []*result) table {
	t := table{head: []string{"config", "rule_id", "ham", "spam", "phishing", "ham_share"}}
	for _, r := range results {
		per := map[string]map[string]int{}
		nHam := 0
		for _, m := range r.msgs {
			if m.label == "ham" {
				nHam++
			}
			seen := map[string]bool{}
			for _, f := range m.findings {
				if seen[f.rule] {
					continue
				}
				seen[f.rule] = true
				if per[f.rule] == nil {
					per[f.rule] = map[string]int{}
				}
				per[f.rule][m.label]++
			}
		}
		ids := make([]string, 0, len(per))
		for id := range per {
			ids = append(ids, id)
		}
		slices.Sort(ids)
		for _, id := range ids {
			c := per[id]
			t.rows = append(t.rows, []string{r.config, id, strconv.Itoa(c["ham"]), strconv.Itoa(c["spam"]),
				strconv.Itoa(c["phishing"]), pct(c["ham"], nHam)})
		}
	}
	return t
}

func saRules(sa []saMsg) table {
	t := table{head: []string{"rule", "ham", "spam", "phishing"}}
	per := map[string]map[string]int{}
	for _, m := range sa {
		for _, r := range m.rules {
			if per[r] == nil {
				per[r] = map[string]int{}
			}
			per[r][m.label]++
		}
	}
	ids := make([]string, 0, len(per))
	for id := range per {
		ids = append(ids, id)
	}
	sort.Slice(ids, func(i, j int) bool {
		a, b := per[ids[i]], per[ids[j]]
		if a["ham"] != b["ham"] {
			return a["ham"] > b["ham"]
		}
		return ids[i] < ids[j]
	})
	for _, id := range ids {
		c := per[id]
		t.rows = append(t.rows, []string{id, strconv.Itoa(c["ham"]), strconv.Itoa(c["spam"]), strconv.Itoa(c["phishing"])})
	}
	return t
}

// percentile by nearest rank on a sorted copy.
func percentile(v []float64, p float64) float64 {
	if len(v) == 0 {
		return math.NaN()
	}
	s := slices.Clone(v)
	slices.Sort(s)
	i := int(math.Ceil(p/100*float64(len(s)))) - 1
	return s[max(0, min(i, len(s)-1))]
}

func latRow(config, scope string, v []float64) []string {
	if len(v) == 0 {
		return []string{config, scope, "0", "", "", "", "", ""}
	}
	sum := 0.0
	for _, x := range v {
		sum += x
	}
	return []string{config, scope, strconv.Itoa(len(v)), ff(percentile(v, 50), 2), ff(percentile(v, 95), 2),
		ff(percentile(v, 99), 2), ff(percentile(v, 100), 2), ff(sum/float64(len(v)), 2)}
}

func latency(results []*result, sa []saMsg) table {
	t := table{head: []string{"config", "scope", "n", "p50_ms", "p95_ms", "p99_ms", "max_ms", "mean_ms"}}
	for _, r := range results {
		var order []string
		per := map[string][]float64{}
		var proc, smtp []float64
		for _, m := range r.msgs {
			proc = append(proc, m.processingMs)
			smtp = append(smtp, m.smtpMs)
			for _, ru := range m.runs {
				if ru.skipped != "" {
					continue
				}
				if _, ok := per[ru.plugin]; !ok {
					order = append(order, ru.plugin)
				}
				per[ru.plugin] = append(per[ru.plugin], ru.durationMs)
			}
		}
		for _, p := range order {
			t.rows = append(t.rows, latRow(r.config, "plugin "+p, per[p]))
		}
		t.rows = append(t.rows, latRow(r.config, "message: pipeline", proc))
		t.rows = append(t.rows, latRow(r.config, "message: SMTP end to end", smtp))
	}
	if sa != nil {
		var v []float64
		for _, m := range sa {
			v = append(v, m.ms)
		}
		t.rows = append(t.rows, latRow("spamassassin", "message: spamc round trip", v))
	}
	return t
}

func llmUsage(results []*result) table {
	t := table{head: []string{"config", "model", "messages", "llm_calls", "call_share", "errors", "cache_hits",
		"tokens_in", "tokens_out", "cost_usd", "tokens_in_per_1000_msgs", "tokens_out_per_1000_msgs",
		"cost_usd_per_1000_msgs", "llm_latency_p50_ms", "llm_latency_p95_ms"}}
	for _, r := range results {
		calls, errs, hits := 0, 0, 0
		var tin, tout, cost float64
		var lat []float64
		models := map[string]int{}
		enabled := false
		for _, m := range r.msgs {
			if m.model != "" {
				models[m.model]++
			}
			for _, ru := range m.runs {
				if ru.plugin != "llm" {
					continue
				}
				enabled = true
				if ru.skipped != "" {
					continue
				}
				calls++
				if ru.err != "" {
					errs++
				}
				hits += int(ru.metrics["cache_hit"])
				tin += ru.metrics["tokens_in"]
				tout += ru.metrics["tokens_out"]
				cost += ru.metrics["cost_usd"]
				if v, ok := ru.metrics["latency_ms"]; ok && ru.err == "" {
					lat = append(lat, v)
				}
			}
		}
		if !enabled {
			continue
		}
		model := ""
		best := 0
		for k, v := range models {
			if v > best {
				model, best = k, v
			}
		}
		n := len(r.msgs)
		per := func(x float64) string {
			if n == 0 {
				return ""
			}
			return ff(x/float64(n)*1000, 4)
		}
		p50, p95 := "", ""
		if len(lat) > 0 {
			p50, p95 = ff(percentile(lat, 50), 0), ff(percentile(lat, 95), 0)
		}
		t.rows = append(t.rows, []string{r.config, model, strconv.Itoa(n), strconv.Itoa(calls), pct(calls, n),
			strconv.Itoa(errs), strconv.Itoa(hits), ff(tin, 0), ff(tout, 0), ff(cost, 6),
			per(tin), per(tout), per(cost), p50, p95})
	}
	return t
}
