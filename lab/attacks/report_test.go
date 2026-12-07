package attacks

import (
	"flag"
	"fmt"
	"os"
	"slices"
	"strings"
	"testing"

	"scalemail/internal/core"
	"scalemail/internal/pipeline"
)

var (
	report    = flag.String("report", "", "write the per-language static report (Markdown) to this file, - for standard output")
	langsFlag = flag.String("langs", "", "languages for -report, comma-separated (en, ru, zh, uk, de); empty for all")
)

// langRow counts one language and set of the static report.
type langRow struct {
	lang, set                       string
	att, attMin, attGate, attEither int
	leg, legOK, legGate             int
	missed                          []string // attacks neither at minimum nor sent to the model
	flagged                         []string // legitimate mail tagged or worse
}

// TestStaticReport is the offline mode of the measurement (run.sh
// --static): the static stages per sample and a table per language and
// set. "Sent to the model" means the LLM entry's when expression in
// lab/gateway.yaml is true for the message after the static stages; the
// model itself is not called. Skipped without -report:
//
//	go test ./lab/attacks -run TestStaticReport -report - -langs ru,zh
func TestStaticReport(t *testing.T) {
	if *report == "" {
		t.Skip("no -report")
	}
	var langs []string
	if *langsFlag != "" {
		langs = strings.Split(*langsFlag, ",")
	}
	e, th := staticEngine(t)
	when := llmWhen(t)
	rows := map[string]*langRow{}
	var order []string
	var detail strings.Builder
	detail.WriteString("| Sample | Lang | Set | Class | Min | Static | Score | Rules | Topic | lang guess/script/covered | Sent to model |\n")
	detail.WriteString("|---|---|---|---|---|---|---|---|---|---|---|\n")
	for _, s := range All() {
		if len(langs) > 0 && !slices.Contains(langs, s.Language()) {
			continue
		}
		res, m := runStaticMsg(t, e, s, s.Bytes())
		gate := res.gate
		if !res.i18n {
			gate = evalGate(t, when, m)
		}
		key := s.Language() + "/" + s.Set()
		r := rows[key]
		if r == nil {
			r = &langRow{lang: s.Language(), set: s.Set()}
			rows[key] = r
			order = append(order, key)
		}
		ok := meets(res.disposition, s.Min)
		class := "attack"
		if s.Legit {
			class = "legit"
			r.leg++
			if res.score < th.Tag {
				r.legOK++
			} else {
				r.flagged = append(r.flagged, s.ID)
			}
			if gate {
				r.legGate++
			}
		} else {
			r.att++
			if ok {
				r.attMin++
			}
			if gate {
				r.attGate++
			}
			if ok || gate {
				r.attEither++
			} else {
				r.missed = append(r.missed, s.ID)
			}
		}
		if s.Lang == "" && !slices.Contains(langs, "en") {
			continue // the English set gets its summary row only, unless asked for
		}
		yes := map[bool]string{true: "yes", false: "no"}
		fmt.Fprintf(&detail, "| %s | %s | %s | %s | %s | %s | %d | %s | %s | %s | %s |\n", s.ID, s.Language(), s.Set(), class, s.Min,
			res.disposition, res.score, strings.Join(res.rules, " "), res.topic, m.Annotations["lang.guess"]+"/"+m.Annotations["lang.script"]+"/"+m.Annotations["lang.covered"], yes[gate])
	}
	var out strings.Builder
	out.WriteString("| Lang | Set | Attacks | At or above minimum, static | Sent to the model | Either | Legitimate | Delivered untagged, static | Legitimate sent to the model |\n")
	out.WriteString("|---|---|---|---|---|---|---|---|---|\n")
	for _, k := range order {
		r := rows[k]
		fmt.Fprintf(&out, "| %s | %s | %d | %d | %d | %d | %d | %d | %d |\n", r.lang, r.set, r.att, r.attMin, r.attGate, r.attEither, r.leg, r.legOK, r.legGate)
	}
	out.WriteString("\n")
	for _, k := range order {
		r := rows[k]
		if len(r.missed) > 0 {
			fmt.Fprintf(&out, "- %s: attacks neither at their minimum nor sent to the model: %s\n", k, strings.Join(r.missed, ", "))
		}
		if len(r.flagged) > 0 {
			fmt.Fprintf(&out, "- %s: legitimate mail tagged or worse: %s\n", k, strings.Join(r.flagged, ", "))
		}
	}
	out.WriteString("\n" + detail.String())
	if *report == "-" {
		fmt.Print(out.String())
		return
	}
	if err := os.WriteFile(*report, []byte(out.String()), 0o644); err != nil {
		t.Fatal(err)
	}
}

func evalGate(t *testing.T, when string, m *core.Message) bool {
	t.Helper()
	ok, err := pipeline.EvalWhen(when, m)
	if err != nil {
		t.Fatal(err)
	}
	return ok
}
