package feeds

// OpenPhish community feed: phishing URLs, one per line, no key. Updated
// every 12 hours, about 300 URLs. Non-commercial use only; the terms
// (https://openphish.com/terms.html) allow academic and personal research.
// openphish.com/feed.txt redirects to the copy on GitHub, which answers
// conditional requests.
const openphishURL = "https://openphish.com/feed.txt"

func init() {
	Register("openphish", func(c FeedConfig) (Feed, error) {
		src, err := plainSource(c, openphishURL)
		if err != nil {
			return nil, err
		}
		c.Indicator = "url"
		p, err := newPlainParser(c, "phishing")
		if err != nil {
			return nil, err
		}
		return &simpleFeed{name: c.Name, src: src, parse: p.parse}, nil
	})
}
