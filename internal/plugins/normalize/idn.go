// Package normalize holds the built-in normalizer plugins. normalize-idn
// gives domain, url and email artifacts their canonical form and the
// attributes look-alike detection needs. The functions Domain, URL, Email
// and Skeleton are exported so that other packages (indicator feeds,
// heuristics) can bring their own data to the same form.
package normalize

import (
	"context"
	"maps"

	"scalemail/internal/core"
	"scalemail/internal/plugins"
)

func init() {
	plugins.Register("normalize-idn", func(decode func(any) error) (core.Plugin, error) {
		return IDN{}, nil
	})
}

// IDN is the normalize-idn plugin. It has no settings.
type IDN struct{}

func (IDN) Info() core.PluginInfo {
	return core.PluginInfo{
		Name:        "normalize-idn",
		Version:     "1.0.0",
		Description: "Canonical form of domains, URLs and addresses: case, trailing dot, punycode, default ports, confusable skeleton",
	}
}

// Process returns a replacement for every domain, url and email artifact
// whose canonical form or attributes are not yet set, so running it twice
// changes nothing.
func (IDN) Process(ctx context.Context, m *core.Message) (core.Delta, error) {
	var out []core.Artifact
	for i, a := range m.Artifacts {
		if i%256 == 0 {
			if err := ctx.Err(); err != nil {
				return core.Delta{}, err
			}
		}
		n, attrs, ok := canonical(a)
		if !ok {
			continue
		}
		if n == a.Normalized && containsAll(a.Attrs, attrs) {
			continue
		}
		r := a
		r.Normalized = n
		r.Attrs = maps.Clone(a.Attrs)
		if r.Attrs == nil {
			r.Attrs = map[string]string{}
		}
		maps.Copy(r.Attrs, attrs)
		out = append(out, r)
	}
	return core.Delta{Artifacts: out, Metrics: map[string]float64{"normalized": float64(len(out))}}, nil
}

// canonical computes the normalized value and the attributes to add:
// ascii (punycode form), skeleton (confusable-folded host or domain, for
// comparing with protected names), and for urls and emails the canonical
// host or domain.
func canonical(a core.Artifact) (string, map[string]string, bool) {
	switch a.Type {
	case core.ArtifactDomain:
		u, asc, ok := Domain(a.Value)
		if !ok {
			return "", nil, false
		}
		return u, map[string]string{"ascii": asc, "skeleton": Skeleton(u)}, true
	case core.ArtifactURL:
		// The extractor puts the refanged or resolved URL in "effective"
		// when it differs from what was written.
		raw := a.Value
		if e := a.Attrs["effective"]; e != "" {
			raw = e
		}
		c, asc, host, ok := URL(raw)
		if !ok {
			return "", nil, false
		}
		return c, map[string]string{"ascii": asc, "host": host, "skeleton": Skeleton(host)}, true
	case core.ArtifactEmail:
		c, asc, domain, ok := Email(a.Value)
		if !ok {
			return "", nil, false
		}
		return c, map[string]string{"ascii": asc, "domain": domain, "skeleton": Skeleton(domain)}, true
	}
	return "", nil, false
}

func containsAll(have, want map[string]string) bool {
	for k, v := range want {
		if have[k] != v {
			return false
		}
	}
	return true
}
