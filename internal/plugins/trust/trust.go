// Package trust is the built-in plugin "trust". It decides whether the
// sender of a message is trusted and says so in the annotation trust.sender,
// which the heuristics and `when` expressions read (see docs/architecture.md,
// "Trusted domains"). It adds no findings and no score: trust can only make
// later checks skip wording-based judgement, never lower a score.
//
// A sender is trusted when
//   - the message passed DMARC (auth.dmarc=pass, from the auth plugin) for a
//     single From domain that is a trusted domain of the company context or
//     under one, or
//   - it is an authenticated submission (SMTP login) with a From address in
//     one of the organisation's own domains.
//
// A trusted domain in From without one of these gives nothing: the auth
// plugin's annotations are the only evidence that the domain really sent
// the message. The plugin must therefore run after auth (phase network,
// after the auth entry); placed before it, it trusts nobody inbound.
package trust

import (
	"context"
	"strconv"
	"strings"

	"scalemail/internal/core"
	"scalemail/internal/mailaddr"
	"scalemail/internal/orgctx"
	"scalemail/internal/plugins"
)

const (
	ID = "trust"

	// Annotations. Remote plugins cannot set annotations with this prefix
	// (the pipeline drops them), so a later plugin can rely on them.
	AnnotationSender = "trust.sender" // "true" when trusted, absent otherwise
	AnnotationReason = "trust.reason" // "dmarc:<trusted domain>" or "submission"
	AnnotationLinks  = "trust.links"  // number of links to trusted domains, when there are any
)

func init() {
	plugins.Register(ID, func(decode func(into any) error) (core.Plugin, error) {
		var s struct{}
		if err := decode(&s); err != nil {
			return nil, err
		}
		return Plugin{}, nil
	})
}

// Plugin has no state; the trusted domains come with each message's
// company context snapshot.
type Plugin struct{}

func (Plugin) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        ID,
		Version:     "1.0.0",
		Description: "Marks a sender as trusted (trust.sender) when the message passes DMARC for a trusted domain or is an authenticated internal submission; no findings",
	}
}

func (Plugin) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	if err := ctx.Err(); err != nil {
		return core.Delta{}, err
	}
	ann := map[string]string{}
	if reason, ok := Sender(m); ok {
		ann[AnnotationSender] = "true"
		ann[AnnotationReason] = reason
	}
	n := 0
	for _, a := range m.ArtifactsOf(core.ArtifactURL) {
		if h := a.Attrs["host"]; h != "" {
			if _, ok := orgctx.TrustedDomain(m.Org, h); ok {
				n++
			}
		}
	}
	if n > 0 {
		ann[AnnotationLinks] = strconv.Itoa(n)
	}
	if len(ann) == 0 {
		return core.Delta{}, nil
	}
	return core.Delta{Annotations: ann}, nil
}

// Sender applies the rules of the package comment to m and returns why the
// sender is trusted.
func Sender(m *core.Message) (string, bool) {
	if m.Org == nil {
		return "", false
	}
	if m.Envelope.AuthUser != "" {
		d := fromDomain(m)
		if _, own := orgctx.Covers(d, m.Org.Domains); own {
			return "submission", true
		}
		return "", false
	}
	if len(m.Org.TrustedDomains) == 0 || m.Annotations["auth.dmarc"] != "pass" {
		return "", false
	}
	// Several From domains: auth.dmarc is the worst of them, but trust would
	// then hang on whichever one is listed. Not worth the ambiguity.
	d := m.Annotations["auth.from_domain"]
	if d == "" || strings.Contains(d, ",") {
		return "", false
	}
	if t, ok := orgctx.TrustedDomain(m.Org, d); ok {
		return "dmarc:" + t, true
	}
	return "", false
}

// fromDomain is the domain of the single From address, or "".
func fromDomain(m *core.Message) string {
	list, err := mailaddr.ParseList(m.Header().Get("From"))
	if err != nil || len(list) != 1 {
		return ""
	}
	at := strings.LastIndexByte(list[0].Address, '@')
	if at < 0 {
		return ""
	}
	return strings.ToLower(list[0].Address[at+1:])
}
