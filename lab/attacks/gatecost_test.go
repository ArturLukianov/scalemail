package attacks

import (
	"bytes"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"
)

var (
	gateDir = flag.String("gate-dir", "", "for TestGateCost: a directory of messages (one per file, or mbox files) to count LLM calls over")
	gateMax = flag.Int("gate-max", 0, "for TestGateCost: stop after this many messages (0: all)")
)

// gateBeforeLang is the LLM gate of lab/gateway.yaml before the language
// clause (task/22), for TestGateCost's comparison.
const gateBeforeLang = `(score >= 3 || annotations["topic.account"] != "") && score < 20 && annotations["trust.sender"] != "true"`

// TestGateCost estimates the model calls the language clause of the LLM
// gate adds on a corpus: every message goes through the static stages as
// inbound mail from an outside, untrusted sender, and both gates are
// evaluated. Offline; skipped without -gate-dir. With the corpora of
// eval/fetch.sh:
//
//	go test ./lab/attacks -run TestGateCost -v -args -gate-dir eval/corpora
func TestGateCost(t *testing.T) {
	if *gateDir == "" {
		t.Skip("no -gate-dir")
	}
	e, _ := staticEngine(t)
	when := llmWhen(t)
	type row struct{ n, before, after int }
	rows := map[string]*row{}
	total := &row{}
	seen := 0
	err := filepath.WalkDir(*gateDir, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || (*gateMax > 0 && seen >= *gateMax) {
			return err
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		for _, msg := range splitMbox(raw) {
			if *gateMax > 0 && seen >= *gateMax {
				break
			}
			seen++
			_, m := runStaticMsg(t, e, Sample{Sender: "attacker"}, msg)
			key := m.Annotations["lang.guess"] + "/" + m.Annotations["lang.script"] + "/" + m.Annotations["lang.covered"]
			r := rows[key]
			if r == nil {
				r = &row{}
				rows[key] = r
			}
			b, a := evalGate(t, gateBeforeLang, m), evalGate(t, when, m)
			for _, x := range []*row{r, total} {
				x.n++
				if b {
					x.before++
				}
				if a {
					x.after++
				}
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	keys := make([]string, 0, len(rows))
	for k := range rows {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var out strings.Builder
	out.WriteString("| lang guess/script/covered | Messages | Model calls, gate before | Model calls, gate after | Added |\n|---|---|---|---|---|\n")
	for _, k := range append(keys, "total") {
		r := rows[k]
		if k == "total" {
			r = total
		}
		fmt.Fprintf(&out, "| %s | %d | %d | %d | %d |\n", k, r.n, r.before, r.after, r.after-r.before)
	}
	t.Log("\n" + out.String())
}

// splitMbox returns the messages of an mbox file, or the file itself when
// it does not start with a "From " line.
func splitMbox(raw []byte) [][]byte {
	if !bytes.HasPrefix(raw, []byte("From ")) {
		return [][]byte{raw}
	}
	var out [][]byte
	for _, part := range bytes.Split(raw, []byte("\nFrom ")) {
		if i := bytes.IndexByte(part, '\n'); i >= 0 {
			out = append(out, part[i+1:])
		}
	}
	return out
}
