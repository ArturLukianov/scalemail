// Package blocklist is the built-in plugin "blocklist". It matches the
// envelope sender and the From, Sender and Reply-To header addresses
// against the operator's blocklist (package internal/blocklist) and asks
// for rejection or quarantine with the finding BLOCK-SENDER.
//
// It runs first in phase cheap and needs no network, so that a rejected
// message stops before the network and expensive phases (the pipeline's
// early stop): no RDAP lookups, page fetches or model calls for a blocked
// sender. Its findings carry an action only when its configuration entry
// has allow_blocking: true.
//
// Authenticated submissions (SMTP login: outbound mail of own users) are not
// checked unless the setting check_outbound is true.
package blocklist

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	bl "scalemail/internal/blocklist"
	"scalemail/internal/core"
	"scalemail/internal/mailaddr"
	"scalemail/internal/plugins"
)

const (
	ID   = "blocklist"
	Rule = "BLOCK-SENDER"

	// AnnotationEntries lists the IDs of the matched entries ("12,15"), for
	// the console's link to the list. Built-in plugins only.
	AnnotationEntries = "blocklist.entries"
)

// Source is the list the plugin reads; *blocklist.Service.
type Source interface {
	Snapshot() *bl.Snapshot
	Hit(id uint, t time.Time)
}

type settings struct {
	// CheckOutbound also checks authenticated submissions.
	CheckOutbound bool `yaml:"check_outbound"`
}

func init() {
	plugins.Register(ID, func(decode func(into any) error) (core.Plugin, error) {
		var s settings
		if err := decode(&s); err != nil {
			return nil, err
		}
		return &Plugin{settings: s, now: time.Now}, nil
	})
}

// Plugin matches senders against the list of its Source. Without a source
// (SetSource not called) the list is empty and it finds nothing.
type Plugin struct {
	settings settings
	src      atomic.Pointer[Source]
	now      func() time.Time
}

// New returns a plugin reading src, for tests and wiring.
func New(src Source, checkOutbound bool) *Plugin {
	p := &Plugin{settings: settings{CheckOutbound: checkOutbound}, now: time.Now}
	p.SetSource(src)
	return p
}

// SetSource gives the plugin its list; the gateway calls it at start-up.
func (p *Plugin) SetSource(src Source) { p.src.Store(&src) }

func (p *Plugin) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        ID,
		Version:     "1.0.0",
		Description: "Rejects or quarantines mail from blocked sender addresses and domains (envelope sender, From, Sender, Reply-To)",
		Rules: []core.RuleInfo{{
			ID:              Rule,
			Description:     "Sender address or domain is on the blocklist",
			DefaultSeverity: core.SeverityCritical,
		}},
	}
}

// Fields checked, in the order they are reported.
var headerFields = []string{"From", "Sender", "Reply-To"}

// maxPerField bounds the addresses taken from one field.
const maxPerField = 50

type match struct {
	field, addr string
	entry       *bl.Entry
}

func (p *Plugin) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	if err := ctx.Err(); err != nil {
		return core.Delta{}, err
	}
	sp := p.src.Load()
	if sp == nil || *sp == nil {
		return core.Delta{}, nil
	}
	src := *sp
	snap := src.Snapshot()
	if snap.Len() == 0 {
		return core.Delta{}, nil
	}
	if m.Envelope.AuthUser != "" && !p.settings.CheckOutbound {
		return core.Delta{}, nil
	}
	now := p.now()
	var matches []match
	check := func(field, addr string) {
		for _, e := range snap.MatchAddress(addr, now) {
			matches = append(matches, match{field: field, addr: addr, entry: e})
		}
	}
	if from := strings.Trim(strings.TrimSpace(m.Envelope.MailFrom), "<>"); from != "" {
		check("envelope.from", from)
	}
	h := m.Header()
	for _, name := range headerFields {
		for _, addr := range addresses(h[name]) {
			check("header."+name, addr)
		}
	}
	if len(matches) == 0 {
		return core.Delta{}, nil
	}

	action := core.ActionQuarantine
	var ids []uint
	var ev []string
	for _, mt := range matches {
		if mt.entry.Action == bl.ActionReject {
			action = core.ActionReject
		}
		if !slices.Contains(ids, mt.entry.ID) {
			ids = append(ids, mt.entry.ID)
			src.Hit(mt.entry.ID, now)
		}
		if len(ev) < 10 {
			ev = append(ev, fmt.Sprintf("%s %s matched %s entry %s (#%d, %s)",
				mt.field, mt.addr, mt.entry.Kind, mt.entry.Value, mt.entry.ID, mt.entry.Action))
		}
	}
	idList := make([]string, len(ids))
	for i, id := range ids {
		idList[i] = strconv.FormatUint(uint64(id), 10)
	}
	return core.Delta{
		Findings: []core.Finding{{
			RuleID:   Rule,
			Severity: core.SeverityCritical,
			Title:    "Sender is on the blocklist",
			Evidence: strings.Join(ev, "; "),
			Action:   action,
		}},
		Annotations: map[string]string{AnnotationEntries: strings.Join(idList, ",")},
	}, nil
}

// addrLike finds address-shaped tokens in a header that does not parse,
// so that a malformed From cannot hide a blocked address.
var addrLike = regexp.MustCompile(`[^\s<>()\[\],;:"@]+@[^\s<>()\[\],;:"@]+`)

// addresses returns the addresses of every occurrence of a header field
// (a message may carry the field twice; clients show one or the other).
func addresses(values []string) []string {
	var out []string
	for _, v := range values {
		if len(out) >= maxPerField {
			break
		}
		if list, err := mailaddr.ParseList(v); err == nil {
			for _, a := range list {
				out = append(out, a.Address)
			}
			continue
		}
		for _, a := range addrLike.FindAllString(v, maxPerField) {
			out = append(out, strings.TrimRight(a, "."))
		}
	}
	if len(out) > maxPerField {
		out = out[:maxPerField]
	}
	return out
}
