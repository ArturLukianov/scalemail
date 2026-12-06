package main

import (
	"fmt"
	"html"
	"math"
	"strconv"
	"strings"
)

// Categorical colours in fixed order (validated reference palette, light
// mode); series keep their slot whatever else is shown.
var seriesColors = []string{"#257de0", "#f47230", "#00b894", "#f2a600", "#ee7fac", "#008a17", "#6a4ce2", "#ec4647"}

const (
	inkPrimary   = "#1f1f1f"
	inkSecondary = "#6b6b6b"
	gridColor    = "#e6e6e6"
)

type barChart struct {
	title, subtitle string
	groups          []string
	series          []string
	values          [][]float64 // [group][series]; NaN means no value
	format          func(float64) string
	logScale        bool
	colors          []string // per series; default: the categorical order
}

func (c barChart) color(i int) string {
	if i < len(c.colors) {
		return c.colors[i]
	}
	return seriesColors[i%len(seriesColors)]
}

// render draws a grouped bar chart: one axis, thin bars with rounded data
// ends, a 2px gap between neighbours, a legend, and a tooltip per bar.
func (c barChart) render() string {
	const (
		w, h               = 860, 420
		left, right        = 64, 20
		top, bottom        = 92, 64
		barGap, groupInner = 2.0, 0.7
	)
	pw, ph := float64(w-left-right), float64(h-top-bottom)
	maxV := 0.0
	minPos := math.Inf(1)
	for _, g := range c.values {
		for _, v := range g {
			if !math.IsNaN(v) {
				maxV = math.Max(maxV, v)
				if v > 0 {
					minPos = math.Min(minPos, v)
				}
			}
		}
	}
	var ticks []float64
	var y func(float64) float64
	if c.logScale {
		lo := math.Pow(10, math.Floor(math.Log10(math.Max(minPos, 1e-3))))
		hi := math.Pow(10, math.Ceil(math.Log10(math.Max(maxV, lo*10))))
		y = func(v float64) float64 {
			v = math.Max(v, lo)
			return float64(top) + ph - ph*(math.Log10(v)-math.Log10(lo))/(math.Log10(hi)-math.Log10(lo))
		}
		for t := lo; t <= hi*1.0001; t *= 10 {
			ticks = append(ticks, t)
		}
	} else {
		hi := niceMax(maxV)
		y = func(v float64) float64 { return float64(top) + ph - ph*v/hi }
		for i := 0; i <= 5; i++ {
			ticks = append(ticks, hi*float64(i)/5)
		}
	}
	var b strings.Builder
	fmt.Fprintf(&b, `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="%d" height="%d" font-family="system-ui, -apple-system, Segoe UI, sans-serif" role="img" aria-label="%s">`+"\n",
		w, h, w, h, esc(c.title))
	fmt.Fprintf(&b, `<rect width="%d" height="%d" fill="#ffffff"/>`+"\n", w, h)
	fmt.Fprintf(&b, `<text x="%d" y="26" font-size="16" font-weight="600" fill="%s">%s</text>`+"\n", left, inkPrimary, esc(c.title))
	fmt.Fprintf(&b, `<text x="%d" y="46" font-size="12" fill="%s">%s</text>`+"\n", left, inkSecondary, esc(c.subtitle))
	// Legend, always present for two or more series.
	lx := float64(left)
	for i, s := range c.series {
		fmt.Fprintf(&b, `<rect x="%.1f" y="60" width="12" height="12" rx="3" fill="%s"/>`, lx, c.color(i))
		fmt.Fprintf(&b, `<text x="%.1f" y="70.5" font-size="12" fill="%s">%s</text>`+"\n", lx+17, inkPrimary, esc(s))
		lx += 17 + float64(7*len(s)) + 22
	}
	for _, t := range ticks {
		ty := y(t)
		fmt.Fprintf(&b, `<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" stroke="%s" stroke-width="1"/>`, left, w-right, ty, ty, gridColor)
		fmt.Fprintf(&b, `<text x="%d" y="%.1f" font-size="11" text-anchor="end" fill="%s">%s</text>`+"\n", left-6, ty+4, inkSecondary, esc(c.format(t)))
	}
	n := len(c.groups)
	if n == 0 {
		b.WriteString("</svg>\n")
		return b.String()
	}
	gw := pw / float64(n)
	ns := float64(len(c.series))
	bw := (gw*groupInner - barGap*(ns-1)) / ns
	base := y(0)
	if c.logScale {
		base = float64(top) + ph
	}
	for gi, g := range c.groups {
		gx := float64(left) + gw*float64(gi) + gw*(1-groupInner)/2
		for si := range c.series {
			v := c.values[gi][si]
			if math.IsNaN(v) {
				continue
			}
			x := gx + float64(si)*(bw+barGap)
			ty := y(v)
			if base-ty < 1 && v > 0 {
				ty = base - 1
			}
			fmt.Fprintf(&b, `<path d="%s" fill="%s"><title>%s, %s: %s</title></path>`+"\n",
				roundedTop(x, ty, bw, base-ty), c.color(si), esc(g), esc(c.series[si]), esc(c.format(v)))
		}
		fmt.Fprintf(&b, `<text x="%.1f" y="%d" font-size="12" text-anchor="middle" fill="%s">%s</text>`+"\n",
			float64(left)+gw*(float64(gi)+0.5), h-bottom+18, inkPrimary, esc(g))
	}
	fmt.Fprintf(&b, `<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" stroke="%s" stroke-width="1"/>`+"\n", left, w-right, base, base, inkSecondary)
	b.WriteString("</svg>\n")
	return b.String()
}

// roundedTop is a bar anchored at the baseline with 4px rounded data end.
func roundedTop(x, y, w, h float64) string {
	r := math.Min(4, math.Min(w/2, h))
	if h <= 0 {
		return ""
	}
	return fmt.Sprintf("M%.1f %.1f V%.1f Q%.1f %.1f %.1f %.1f H%.1f Q%.1f %.1f %.1f %.1f V%.1f Z",
		x, y+h, y+r, x, y, x+r, y, x+w-r, x+w, y, x+w, y+r, y+h)
}

func niceMax(v float64) float64 {
	if v <= 0 {
		return 1
	}
	exp := math.Pow(10, math.Floor(math.Log10(v)))
	for _, m := range []float64{1, 2, 2.5, 5, 10} {
		if m*exp >= v {
			return m * exp
		}
	}
	return 10 * exp
}

func esc(s string) string { return html.EscapeString(s) }

func num(s string) float64 {
	v, err := strconv.ParseFloat(s, 64)
	if err != nil {
		return math.NaN()
	}
	return v
}

// detectionSVG: precision, recall and false-positive rate at the tag
// threshold for each system.
func detectionSVG(t table) string {
	c := barChart{
		title:    "Detection at the tag threshold",
		subtitle: "Spam and phishing are positives, ham negatives. SpamAssassin at its default required_score.",
		series:   []string{"precision", "recall", "false-positive rate"},
		format:   func(v float64) string { return strconv.FormatFloat(v, 'f', 2, 64) },
	}
	for _, r := range t.rows {
		if !strings.HasPrefix(r[1], "tag") && r[0] != "spamassassin" {
			continue
		}
		c.groups = append(c.groups, r[0])
		c.values = append(c.values, []float64{num(r[10]), num(r[11]), num(r[12])})
	}
	return c.render()
}

// stagesSVG: for each configuration, how many correctly flagged messages
// each rule family was decisive for.
func stagesSVG(t table) string {
	// Each family keeps its colour slot whichever families a run has.
	famOrder := []string{"HEUR", "IOC", "LLM", "EXTRACT", "AUTH", "DLP"}
	present := map[string]bool{}
	var configs []string
	vals := map[string]map[string]float64{}
	for _, r := range t.rows {
		present[r[1]] = true
		if vals[r[0]] == nil {
			vals[r[0]] = map[string]float64{}
			configs = append(configs, r[0])
		}
		vals[r[0]][r[1]] = num(r[5])
	}
	var fams, colors []string
	for i, f := range famOrder {
		if present[f] {
			fams = append(fams, f)
			colors = append(colors, seriesColors[i])
		}
	}
	c := barChart{
		colors:   colors,
		title:    "Which stage decided: spam and phishing flagged because of each rule family",
		subtitle: "Messages at or above the tag threshold that would fall below it without that family's score.",
		series:   fams,
		groups:   configs,
		format:   func(v float64) string { return strconv.FormatFloat(v, 'f', 0, 64) },
	}
	for _, cfg := range configs {
		row := make([]float64, len(fams))
		for i, f := range fams {
			row[i] = vals[cfg][f]
		}
		c.values = append(c.values, row)
	}
	return c.render()
}

// latencySVG: median and 95th percentile per plugin and per message for the
// configuration with the most stages measured.
func latencySVG(t table) string {
	best, bestN := "", 0
	count := map[string]int{}
	for _, r := range t.rows {
		if r[0] != "spamassassin" {
			count[r[0]]++
			if count[r[0]] > bestN {
				best, bestN = r[0], count[r[0]]
			}
		}
	}
	c := barChart{
		title:    "Latency per stage, configuration " + best,
		subtitle: "Milliseconds, logarithmic scale. Plugins that ran (skipped runs excluded), the whole pipeline, and SMTP end to end.",
		series:   []string{"p50", "p95"},
		format: func(v float64) string {
			if v < 1 {
				return strconv.FormatFloat(v, 'g', 2, 64)
			}
			return strconv.FormatFloat(v, 'f', 0, 64)
		},
		logScale: true,
	}
	for _, r := range t.rows {
		if r[0] != best || r[2] == "0" {
			continue
		}
		name := strings.TrimPrefix(strings.TrimPrefix(r[1], "plugin "), "message: ")
		name = strings.Replace(name, "SMTP end to end", "SMTP", 1)
		c.groups = append(c.groups, name)
		c.values = append(c.values, []float64{num(r[3]), num(r[4])})
	}
	return c.render()
}
