package extract

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"scalemail/internal/core"
)

// Rule IDs. All findings of this package are info: they explain why the
// artifacts may be incomplete and never add to the score.
const (
	RuleMalformedMIME   = "EXTRACT-MALFORMED-MIME"
	RuleMalformedHeader = "EXTRACT-MALFORMED-HEADER"
	RuleTooDeep         = "EXTRACT-MIME-TOO-DEEP"
	RuleLimitReached    = "EXTRACT-LIMIT-REACHED"
)

var ruleInfo = map[string]core.RuleInfo{
	RuleMalformedMIME: {ID: RuleMalformedMIME, DefaultSeverity: core.SeverityInfo,
		Description: "The MIME structure or a part encoding is broken; extraction continued as far as possible"},
	RuleMalformedHeader: {ID: RuleMalformedHeader, DefaultSeverity: core.SeverityInfo,
		Description: "An address header could not be parsed strictly; addresses were recovered by pattern"},
	RuleTooDeep: {ID: RuleTooDeep, DefaultSeverity: core.SeverityInfo,
		Description: "MIME parts are nested deeper than max_depth; deeper parts were not examined"},
	RuleLimitReached: {ID: RuleLimitReached, DefaultSeverity: core.SeverityInfo,
		Description: "A size or count limit was reached; some content was cut or skipped"},
}

var ruleTitles = map[string]string{
	RuleMalformedMIME:   "Malformed MIME structure",
	RuleMalformedHeader: "Malformed address header",
	RuleTooDeep:         "MIME nesting too deep",
	RuleLimitReached:    "Extraction limit reached",
}

func rules(ids ...string) []core.RuleInfo {
	out := make([]core.RuleInfo, 0, len(ids))
	for _, id := range ids {
		out = append(out, ruleInfo[id])
	}
	return out
}

// problems collects what went wrong during extraction. A message can have
// hundreds of broken parts, so each rule becomes one finding with a few
// examples as evidence instead of a finding per occurrence.
type problems struct {
	order   []string
	details map[string][]string
	counts  map[string]int
}

const maxEvidenceItems = 5

func (p *problems) add(rule, format string, args ...any) {
	if p.details == nil {
		p.details = map[string][]string{}
		p.counts = map[string]int{}
	}
	if p.counts[rule] == 0 {
		p.order = append(p.order, rule)
	}
	p.counts[rule]++
	if len(p.details[rule]) < maxEvidenceItems {
		p.details[rule] = append(p.details[rule], clip(fmt.Sprintf(format, args...), 200))
	}
}

func (p *problems) has(rule string) bool { return p.counts[rule] > 0 }

func (p *problems) findings() []core.Finding {
	var out []core.Finding
	for _, rule := range p.order {
		ev := strings.Join(p.details[rule], "; ")
		if extra := p.counts[rule] - len(p.details[rule]); extra > 0 {
			ev += fmt.Sprintf("; and %d more", extra)
		}
		out = append(out, core.Finding{
			RuleID:   rule,
			Severity: core.SeverityInfo,
			Title:    ruleTitles[rule],
			Evidence: ev,
		})
	}
	return out
}

// emitter collects artifacts, drops exact duplicates and enforces the
// per-type limit.
type emitter struct {
	max     int
	counts  map[core.ArtifactType]int
	seen    map[string]bool
	out     []core.Artifact
	dropped map[core.ArtifactType]int
}

func newEmitter(maxPerType int) *emitter {
	return &emitter{
		max:     maxPerType,
		counts:  map[core.ArtifactType]int{},
		seen:    map[string]bool{},
		dropped: map[core.ArtifactType]int{},
	}
}

// add returns false when the artifact was a duplicate or over the limit.
func (e *emitter) add(a core.Artifact) bool {
	key := fmt.Sprintf("%d\x00%s\x00%s\x00%s", a.Type, a.Value, a.Location, a.Attrs["text"])
	if e.seen[key] {
		return false
	}
	if e.counts[a.Type] >= e.max {
		e.dropped[a.Type]++
		return false
	}
	e.seen[key] = true
	e.counts[a.Type]++
	e.out = append(e.out, a)
	return true
}

func (e *emitter) full(t core.ArtifactType) bool { return e.counts[t] >= e.max }

// report records dropped artifacts as a limit problem.
func (e *emitter) report(p *problems) {
	for t := core.ArtifactURL; t <= core.ArtifactText; t++ {
		if n := e.dropped[t]; n > 0 {
			p.add(RuleLimitReached, "%d %s artifacts over max_artifacts_per_type=%d dropped", n, t, e.max)
		}
	}
}

// clip cuts s to at most n bytes without splitting a UTF-8 sequence.
func clip(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n]
}

// sanitize makes attacker-controlled names safe to store and show: valid
// UTF-8, no control characters, bounded length.
func sanitize(s string, n int) string {
	s = strings.ToValidUTF8(s, "\uFFFD")
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f || (r >= 0x80 && r < 0xa0) {
			return -1
		}
		return r
	}, s)
	return clip(strings.TrimSpace(s), n)
}
