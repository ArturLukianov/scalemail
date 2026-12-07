package store

import (
	"context"
	"fmt"
	"math/rand/v2"
	"strings"
	"time"

	"scalemail/internal/core"
)

type seedRule struct {
	id, plugin, title string
	sev               core.Severity
	action            core.Action
}

var seedRules = []seedRule{
	{"AUTH-SPF-FAIL", "auth", "SPF check failed", core.SeverityWarning, core.ActionNone},
	{"AUTH-DMARC-REJECT", "auth", "DMARC policy reject", core.SeverityCritical, core.ActionReject},
	{"AUTH-DKIM-INVALID", "auth", "DKIM signature does not verify", core.SeverityWarning, core.ActionNone},
	{"HEUR-DISPLAY-NAME-SPOOF", "heuristics", "Display name of a colleague from an outside domain", core.SeverityError, core.ActionNone},
	{"HEUR-LINK-TEXT-MISMATCH", "heuristics", "Link text shows a different host than the link", core.SeverityWarning, core.ActionNone},
	{"HEUR-LOOKALIKE-DOMAIN", "heuristics", "Sender domain looks like a protected domain", core.SeverityError, core.ActionNone},
	{"HEUR-URGENCY", "heuristics", "Urgent payment language", core.SeverityNotice, core.ActionNone},
	{"IOC-URL-MATCH", "ioc", "URL is on an indicator feed", core.SeverityCritical, core.ActionNone},
	{"IOC-DOMAIN-MATCH", "ioc", "Domain is on an indicator feed", core.SeverityCritical, core.ActionNone},
	{"LLM-PHISHING", "llm", "Language model judges the message as phishing", core.SeverityError, core.ActionNone},
}

var seedPlugins = []struct {
	name  string
	phase core.Phase
}{
	{"mime", core.PhaseExtract}, {"urls", core.PhaseExtract}, {"idn", core.PhaseNormalize},
	{"heuristics", core.PhaseCheap}, {"auth", core.PhaseNetwork}, {"ioc", core.PhaseNetwork},
	{"llm", core.PhaseExpensive},
}

// seedKind is one stream of mail: ordinary correspondence, or a campaign
// that keeps its sender, subject, link host and rules across messages.
type seedKind struct {
	from, subject, url string
	rules, maybe       []string
	weight             int
	internal           bool // may be sent by an authenticated local user
}

var (
	seedKinds = []seedKind{
		{from: "Alice Lab <alice@corp.test>", subject: "Lunch on Friday?", url: "https://docs.corp.test/d/%d", weight: 14, internal: true},
		{from: "Bob Lab <bob@corp.test>", subject: "Re: contract draft", url: "https://docs.corp.test/d/%d", weight: 10, internal: true},
		{from: "Partner Billing <billing@partner.test>", subject: "Invoice 2026-%03d", url: "https://partner.test/invoices/%d", weight: 12},
		{from: "noreply@newsletter.partner.test", subject: "Quarterly report", url: "https://partner.test/news/%d", weight: 8},
		{from: "IT Support <helpdesk@evil.test>", subject: "Password expires today", url: "http://evil.test/login?u=%d",
			rules: []string{"AUTH-SPF-FAIL", "IOC-URL-MATCH"}, maybe: []string{"LLM-PHISHING", "HEUR-URGENCY"}, weight: 8},
		{from: "Alice Lab <alice@c0rp.test>", subject: "<b>Urgent</b> wire transfer", url: "https://xn--crp-qqa.test/pay/%d",
			rules: []string{"HEUR-LOOKALIKE-DOMAIN", "HEUR-DISPLAY-NAME-SPOOF"}, maybe: []string{"HEUR-URGENCY", "LLM-PHISHING"}, weight: 6},
		{from: "\"<script>alert(1)</script>\" <x@mailbox-quota.test>", subject: "Your mailbox is almost full", url: "http://mailbox-quota.test/keep/%d",
			rules: []string{"HEUR-LINK-TEXT-MISMATCH"}, maybe: []string{"IOC-DOMAIN-MATCH", "AUTH-DKIM-INVALID"}, weight: 5},
		{from: "Bob Lab <bob@corp.test>", subject: "Shared document: budget.xlsx", url: "https://files-share.test/s/%d",
			rules: []string{"AUTH-DMARC-REJECT"}, maybe: []string{"AUTH-SPF-FAIL"}, weight: 3},
	}
	seedRcpts = []string{"alice@corp.test", "bob@corp.test", "carol@corp.test", "dave@corp.test"}
)

func pickKind(rng *rand.Rand) seedKind {
	total := 0
	for _, k := range seedKinds {
		total += k.weight
	}
	n := rng.IntN(total)
	for _, k := range seedKinds {
		if n < k.weight {
			return k
		}
		n -= k.weight
	}
	return seedKinds[0]
}

// Seed records n plausible messages spread over the last seven days, for
// front-end work and screenshots. Quarantined ones are held in q when q is
// not nil. It is deterministic for a given seed.
func Seed(ctx context.Context, rec core.Recorder, q core.QuarantineStore, n int, seed uint64) error {
	rng := rand.New(rand.NewPCG(seed, seed^0x9e3779b97f4a7c15))
	end := time.Now()
	for i := range n {
		at := end.Add(-time.Duration(rng.Int64N(int64(7 * 24 * time.Hour))))
		r := seedResult(rng, i, at)
		if r.Verdict.Disposition == core.Quarantine && q != nil {
			if err := q.Hold(ctx, r.Message); err != nil {
				return fmt.Errorf("seed: hold: %w", err)
			}
		}
		if err := rec.Record(ctx, r); err != nil {
			return fmt.Errorf("seed: %w", err)
		}
	}
	return nil
}

func seedResult(rng *rand.Rand, i int, at time.Time) *core.Result {
	pick := func(l []string) string { return l[rng.IntN(len(l))] }
	kind := pickKind(rng)
	from := kind.from
	addr := from
	if j := strings.LastIndexByte(from, '<'); j >= 0 {
		addr = strings.Trim(from[j:], "<>")
	}
	rcpts := []string{pick(seedRcpts)}
	if rng.IntN(4) == 0 {
		rcpts = append(rcpts, pick(seedRcpts))
	}
	subject := kind.subject
	if strings.Contains(subject, "%") {
		subject = fmt.Sprintf(subject, i)
	}
	url := fmt.Sprintf(kind.url, i)
	body := fmt.Sprintf("Hello,\n\nplease see %s and reply today.\n\nRegards\n", url)
	raw := fmt.Sprintf("Received: from mx.partner.test (mx.partner.test [10.77.0.30])\r\n\tby mail.corp.test\r\n"+
		"From: %s\r\nTo: %s\r\nSubject: %s\r\nDate: %s\r\nMessage-ID: <%d@seed.test>\r\n"+
		"MIME-Version: 1.0\r\nContent-Type: text/plain; charset=utf-8\r\n\r\n%s",
		from, strings.Join(rcpts, ", "), subject, at.Format(time.RFC1123Z), i, strings.ReplaceAll(body, "\n", "\r\n"))

	dir := core.Inbound
	authUser := ""
	if kind.internal && rng.IntN(2) == 0 {
		dir, authUser = core.Outbound, strings.TrimSuffix(addr, "@corp.test")
	}
	m := &core.Message{
		ID:         fmt.Sprintf("%012x%08x", at.UnixMilli(), rng.Uint32()),
		QueueID:    fmt.Sprintf("%X", rng.Uint32()),
		ReceivedAt: at,
		Direction:  dir,
		Envelope: core.Envelope{
			ClientIP: fmt.Sprintf("10.77.0.%d", 30+rng.IntN(40)), ClientHostname: "mx.partner.test",
			Helo: "mx.partner.test", MailFrom: addr, RcptTo: rcpts,
			TLS: true, TLSVersion: "TLSv1.3", TLSCipher: "TLS_AES_256_GCM_SHA384", AuthUser: authUser,
		},
		Raw: []byte(raw),
		Artifacts: []core.Artifact{
			{ID: "a1", Type: core.ArtifactText, Value: body, Source: "mime", Location: "body.plain"},
			{ID: "a2", Type: core.ArtifactURL, Value: url, Source: "urls", Location: "body.plain"},
			{ID: "a3", Type: core.ArtifactDomain, Value: strings.Split(strings.SplitN(url, "/", 4)[2], "/")[0], Source: "urls", Location: "url:a2"},
			{ID: "a4", Type: core.ArtifactEmail, Value: addr, Source: "urls", Location: "header.From"},
		},
		Annotations: map[string]string{"auth.spf": pick([]string{"pass", "fail", "softfail", "none"})},
	}

	ids := append([]string(nil), kind.rules...)
	for _, id := range kind.maybe {
		if rng.IntN(2) == 0 {
			ids = append(ids, id)
		}
	}
	for _, id := range ids {
		for _, r := range seedRules {
			if r.id != id {
				continue
			}
			m.Findings = append(m.Findings, core.Finding{
				RuleID: r.id, Plugin: r.plugin, Severity: r.sev, Title: r.title, Action: r.action,
				Evidence: fmt.Sprintf("matched %q", url), ArtifactIDs: []string{"a2"},
			})
		}
	}
	score := 0
	perPlugin := map[string][2]int{}
	disp, reason := core.Accept, ""
	for _, f := range m.Findings {
		score += f.EffectiveScore()
		c := perPlugin[f.Plugin]
		perPlugin[f.Plugin] = [2]int{c[0] + 1, c[1] + f.EffectiveScore()}
		if f.Action == core.ActionReject {
			disp, reason = core.Reject, f.RuleID
		}
	}
	m.Score = score
	if disp != core.Reject {
		switch {
		case score >= 20:
			disp, reason = core.Reject, "threshold reject"
		case score >= 10:
			disp, reason = core.Quarantine, "threshold quarantine"
		case score >= 5:
			disp, reason = core.Tag, "threshold tag"
		case rng.IntN(100) == 0:
			disp, reason = core.TempFail, "plugin auth failed"
		}
	}

	var runs []core.PluginRun
	t := at
	for _, p := range seedPlugins {
		run := core.PluginRun{Plugin: p.name, Phase: p.phase, Started: t}
		switch {
		case p.name == "llm" && (score < 3 || score >= 20):
			run.Skipped = "when is false"
		default:
			run.Duration = time.Duration(200+rng.IntN(3000)) * time.Microsecond
			if p.phase == core.PhaseNetwork {
				run.Duration += time.Duration(rng.IntN(80)) * time.Millisecond
			}
			if p.name == "llm" {
				run.Duration = time.Duration(800+rng.IntN(4000)) * time.Millisecond
				in, out := float64(900+rng.IntN(2000)), float64(60+rng.IntN(200))
				cache := 0.0
				if rng.IntN(5) == 0 {
					cache = 1
				}
				run.Metrics = map[string]float64{
					"tokens_in": in, "tokens_out": out, "cost_usd": (in*0.25 + out*1.25) / 1e6,
					"latency_ms": float64(run.Duration.Milliseconds()), "cache_hit": cache,
				}
			}
			if p.name == "ioc" && rng.IntN(50) == 0 {
				run.Error = "feed cache not loaded"
			}
		}
		c := perPlugin[p.name]
		run.Findings, run.Score = c[0], c[1]
		t = t.Add(run.Duration)
		runs = append(runs, run)
	}
	return &core.Result{
		Message: m,
		Verdict: core.Verdict{Disposition: disp, Score: score, Reason: reason},
		Runs:    runs,
	}
}
