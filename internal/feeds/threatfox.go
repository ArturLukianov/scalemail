package feeds

import (
	"io"
	"net"
	"strings"
)

// ThreatFox (abuse.ch): indicators of malware infrastructure, mostly botnet
// C2 addresses, payload delivery URLs and domains, and sample hashes.
//
// Since 21 October 2026 the exports need a free abuse.ch Auth-Key, as for
// URLhaus. recent.csv covers the past 48 hours, full.csv.zip the past six
// months (indicators older than that expire); full exports are rate-limited
// to about one download a day. Free use is for non-profit purposes only
// (https://abuse.ch/terms-of-use/).
const threatfoxURL = "https://threatfox-api.abuse.ch/v2/files/exports/{key}/recent.csv"

var threatfoxColumns = []string{"first_seen_utc", "ioc_id", "ioc_value", "ioc_type", "threat_type", "fk_malware", "malware_alias", "malware_printable", "last_seen_utc", "confidence_level", "reference", "tags", "anonymous", "reporter"}

func init() {
	Register("threatfox", func(c FeedConfig) (Feed, error) {
		src, err := abusechSource(c, threatfoxURL, "THREATFOX_AUTH_KEY", "ABUSECH_AUTH_KEY")
		return &simpleFeed{name: c.Name, src: src, parse: parseThreatFox}, err
	})
}

func parseThreatFox(r io.Reader, add func(Indicator)) error {
	return readCSV(r, "ioc_value", threatfoxColumns, func(col func(string) string) {
		in := Indicator{
			Value:     col("ioc_value"),
			Threat:    col("threat_type"),
			Malware:   col("malware_printable"),
			FirstSeen: parseFeedTime(col("first_seen_utc")),
		}
		switch strings.ToLower(col("ioc_type")) {
		case "url":
			in.Kind = KindURL
		case "domain":
			in.Kind = KindDomain
		case "ip:port":
			// A C2 address: the port does not matter to a mail gateway,
			// the host does.
			in.Kind = KindIP
			if h, _, err := net.SplitHostPort(in.Value); err == nil {
				in.Value = h
			}
		case "sha256_hash":
			in.Kind = KindSHA256
		default: // md5_hash, sha1_hash: attachments are hashed with SHA-256
			return
		}
		add(in)
	})
}
