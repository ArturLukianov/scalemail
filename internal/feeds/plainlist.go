package feeds

import (
	"bufio"
	"fmt"
	"io"
	"strings"
)

// plainlist: one indicator per line from a URL or a local file, for private
// lists and the lab. Blank lines and lines starting with '#' or ';' are
// skipped. The first field of a line is the indicator; hosts-file lines
// ("0.0.0.0 evil.example") use the second. Defanged forms (hxxp://,
// evil[.]example) are accepted. The kind is detected per line unless the
// "indicator" setting forces one.

func init() {
	Register("plainlist", func(c FeedConfig) (Feed, error) {
		src, err := plainSource(c, "")
		if err != nil {
			return nil, err
		}
		p, err := newPlainParser(c, "listed")
		if err != nil {
			return nil, err
		}
		return &simpleFeed{name: c.Name, src: src, parse: p.parse}, nil
	})
}

type plainParser struct {
	kind   Kind
	forced bool
	threat string
}

func newPlainParser(c FeedConfig, defaultThreat string) (*plainParser, error) {
	p := &plainParser{threat: c.Threat}
	if p.threat == "" {
		p.threat = defaultThreat
	}
	if c.Indicator != "" {
		k, ok := ParseKind(c.Indicator)
		if !ok {
			return nil, fmt.Errorf("indicator %q is not url, domain, ip or sha256", c.Indicator)
		}
		p.kind, p.forced = k, true
	}
	return p, nil
}

var refang = strings.NewReplacer("[.]", ".", "(.)", ".", "{.}", ".", "[:]", ":", "hxxps://", "https://", "hxxp://", "http://", "HXXPS://", "https://", "HXXP://", "http://")

func (p *plainParser) parse(r io.Reader, add func(Indicator)) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		fields := strings.Fields(line)
		v := fields[0]
		if len(fields) > 1 && (v == "0.0.0.0" || v == "127.0.0.1" || v == "::") {
			v = fields[1]
		}
		v = refang.Replace(v)
		k := p.kind
		if !p.forced {
			var ok bool
			if k, ok = detectKind(v); !ok {
				continue
			}
		}
		add(Indicator{Kind: k, Value: v, Threat: p.threat})
	}
	return sc.Err()
}
