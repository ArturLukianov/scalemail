package main

import (
	"bufio"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// report writes report.md: the environment and commands, then every table.
func report(o options, results []*result, sa []saMsg, det, stg, lat, llm table) error {
	var b strings.Builder
	p := func(format string, a ...any) { fmt.Fprintf(&b, format+"\n", a...) }
	env := readKV(filepath.Join(o.dir, "env.txt"))

	p("# Scalemail corpus measurements, %s", filepath.Base(o.dir))
	p("")
	p("## How the numbers were made")
	p("")
	p("- Command: `%s`, then `go run ./eval/analyze -dir %s`.", env["command"], o.dir)
	p("- Run: %s to %s, repository commit %s.", env["started"], env["finished"], env["git_commit"])
	p("- Machine: %s, %s RAM, GPU %s, %s.", env["machine_cpu"], env["machine_ram"], env["machine_gpu"], env["machine_os"])
	p("- Software: Docker %s, Go %s, Postfix %s, %s, %s.", env["docker"], env["go"], env["postfix"], env["dovecot"], env["spamassassin"])
	p("- Local model: %s, served by Ollama %s on the host's GPU.", env["ollama_model"], env["ollama"])
	p("- Replay: %s; every message goes through Postfix and the milter like real inbound mail.", env["replay"])
	if s := readFile(filepath.Join(o.dir, "sample.txt")); s != "" {
		p("- Sample (eval/sample, stratified, fixed seed):")
		for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
			p("  - %s", strings.TrimPrefix(l, "sample: "))
		}
	}
	p("- Corpora: SpamAssassin public corpus (ham: easy_ham, easy_ham_2, hard_ham; spam: spam, spam_2; 2002-2005) and the Nazario phishing corpus 2023-2025 (CC BY 4.0). See eval/SOURCES.")
	p("- **Corpus profile: the auth plugin (SPF, DKIM, DMARC) is disabled.** Old mail replayed from a lab address cannot authenticate as it once did; none of these numbers include the auth stage. The lab scenarios (make lab-scenarios) cover it.")
	p("- The IoC plugin uses only the lab's local list (two lab indicators): no public feed is fetched during corpus runs, so no corpus data leaves the machine. Its row therefore shows the cost of the stage, not the value of real feeds.")
	p("- Policy as in the lab (tag %d, quarantine %d, reject 20; protected domain corp.test); nothing tuned to the corpus.", o.tag, o.quarantine)
	if s := readFile(filepath.Join(o.dir, "containment.txt")); s != "" {
		p("- Containment check: %s.", strings.TrimSpace(s))
	}
	if s := readFile(filepath.Join(o.dir, "skipped.txt")); s != "" {
		for _, l := range strings.Split(strings.TrimSpace(s), "\n") {
			p("- Not run: %s.", l)
		}
	}
	p("")
	p("Configurations:")
	p("")
	for _, r := range results {
		p("- `%s`: %s. %d sent, %d recorded, %d missing.", r.config, r.desc, r.sent, len(r.msgs), r.missing)
	}
	if sa != nil {
		p("- `spamassassin`: baseline, %s, stock rules of the Debian package, `spamd -L` in a container with `--network none` (no DNSBL, Razor, Pyzor, DCC, no Bayes), over the same files. Not part of the mail path.", env["spamassassin"])
	}
	p("")
	p("## Detection")
	p("")
	p("Positives are spam and phishing, negatives ham. A message counts as flagged at the tag threshold when its verdict is tag, quarantine or reject, and at the quarantine threshold when it is quarantine or reject.")
	p("")
	mdTable(&b, det)
	p("")
	p("![detection](detection.svg)")
	p("")
	p("## Contribution per stage")
	p("")
	p("`fired_*`: messages of each label with at least one finding of the family. `decisive_tp`/`decisive_fp`: flagged spam or phishing / flagged ham that would have stayed below the tag threshold without that family's score.")
	p("")
	mdTable(&b, stg)
	p("")
	p("![stages](stages.svg)")
	p("")
	p("Rules by label are in rules.csv; SpamAssassin rules by label in spamassassin-rules.csv.")
	p("")
	p("## Latency")
	p("")
	p("Per plugin: runs that were not skipped. Pipeline: the gateway's processing time per message. SMTP: from connect to the final answer, measured by replay, %s parallel connections.", concurrencyOf(env["command"]))
	p("")
	mdTable(&b, lat)
	p("")
	p("![latency](latency.svg)")
	p("")
	p("## LLM usage and cost")
	p("")
	if len(llm.rows) == 0 {
		p("No configuration with the LLM was run.")
	} else {
		p("`call_share`: LLM calls as a share of all mail. Cost is computed by the plugin from the configured prices (local model: 0). Tokens as reported by the backend. Latency is measured with %s messages in flight, so it includes any waiting for the model server, which may serve requests one after another.", concurrencyOf(env["command"]))
		p("")
		mdTable(&b, llm)
	}
	p("")
	return os.WriteFile(filepath.Join(o.dir, "report.md"), []byte(b.String()), 0o644)
}

func mdTable(b *strings.Builder, t table) {
	b.WriteString("| " + strings.Join(t.head, " | ") + " |\n")
	b.WriteString("|" + strings.Repeat("---|", len(t.head)) + "\n")
	for _, r := range t.rows {
		cells := make([]string, len(r))
		for i, c := range r {
			cells[i] = strings.ReplaceAll(c, "|", "/")
		}
		b.WriteString("| " + strings.Join(cells, " | ") + " |\n")
	}
}

func readFile(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return string(data)
}

func readKV(path string) map[string]string {
	out := map[string]string{}
	f, err := os.Open(path)
	if err != nil {
		return out
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if k, v, ok := strings.Cut(sc.Text(), "="); ok {
			out[k] = v
		}
	}
	return out
}

func concurrencyOf(cmd string) string {
	f := strings.Fields(cmd)
	for i, x := range f {
		if x == "--concurrency" && i+1 < len(f) {
			return f[i+1]
		}
	}
	return "4"
}
