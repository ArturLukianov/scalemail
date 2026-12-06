package feeds

import "io"

// URLhaus (abuse.ch): URLs that distribute malware.
//
// Since 21 October 2026 the exports need a free abuse.ch Auth-Key
// (https://auth.abuse.ch/); the old https://urlhaus.abuse.ch/downloads/...
// URLs answer 410 Gone. recent.csv holds URLs added in the past 30 days and
// is regenerated every 5 minutes. Free use is for non-profit purposes only
// (https://abuse.ch/terms-of-use/). Exports whose name contains "full" are
// rate-limited to about one download a day.
const urlhausURL = "https://urlhaus-api.abuse.ch/v2/files/exports/{key}/recent.csv"

var urlhausColumns = []string{"id", "dateadded", "url", "url_status", "last_online", "threat", "tags", "urlhaus_link", "reporter"}

func init() {
	Register("urlhaus", func(c FeedConfig) (Feed, error) {
		src, err := abusechSource(c, urlhausURL, "URLHAUS_AUTH_KEY", "ABUSECH_AUTH_KEY")
		return &simpleFeed{name: c.Name, src: src, parse: parseURLhaus}, err
	})
}

func parseURLhaus(r io.Reader, add func(Indicator)) error {
	return readCSV(r, "url", urlhausColumns, func(col func(string) string) {
		add(Indicator{
			Kind:      KindURL,
			Value:     col("url"),
			Threat:    col("threat"),
			Malware:   col("tags"),
			FirstSeen: parseFeedTime(col("dateadded")),
		})
	})
}
