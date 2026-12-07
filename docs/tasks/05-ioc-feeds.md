You are working on Scalemail, a mail filtering gateway written in Go for a
university course project. Read `docs/architecture.md` first: it is the
contract, and the paths marked frozen there must not be changed. If the
contract blocks you, stop and report what is missing instead of changing it.
Work only in the paths this task names. Finish with `make test` passing and a
short report: what you built, what you decided, what is left open.

# Task 5: indicator feeds and the IoC plugin

## Goal
Match URLs, domains, addresses and file hashes of a message against public
threat-intelligence feeds, from a local cache, with no network traffic while
mail is being processed.

## Build
- `internal/feeds`: a `Feed` interface (name, URL, fetch and parse into
  indicators of type url, domain, ip or sha256, each with the feed's own
  metadata such as threat type and first-seen date), a fetcher that refreshes
  every feed on its interval with conditional requests, size limits and
  timeouts, and an on-disk cache that survives restarts and is swapped
  atomically. A failed refresh keeps the previous data. Lookups are in memory
  and O(1).
- Adapters: URLhaus and ThreatFox (abuse.ch) and the OpenPhish community
  feed. Check the current download URLs, formats and terms yourself: abuse.ch
  has been moving exports behind a free Auth-Key, so support an optional key
  from an environment variable and document what works without one. Adding a
  feed must be one small file.
- A generic adapter `plainlist` for a URL or file with one indicator per
  line, so the lab and private lists work without code.
- `internal/plugins/ioc`, built-in `ioc`, phase `network`: matches canonical
  artifact values. URLs match exactly and by host; domains also match parent
  domains down to the registrable domain, but never a bare public suffix or a
  shared hosting domain from a built-in allow list (a feed entry for one
  `github.io` page must not flag all of them). Findings: `IOC-URL-MATCH`,
  `IOC-DOMAIN-MATCH`, `IOC-IP-MATCH`, `IOC-HASH-MATCH`, critical, with the
  feed name and threat type in the evidence and the artifact IDs set.
- Expose feed state (indicator count, last success, last error, matches) for
  the API through a small interface the store or API can call; do not
  implement HTTP handlers here.
- Lab: a `plainlist` feed from a file in `lab/` containing a URL and a domain
  under `evil.test`, enabled in `lab/gateway.yaml`; a smoke check that mail
  linking to it is flagged.

## Acceptance
- Parser tests on recorded samples of each feed (small excerpts in
  `testdata/`, with the source and date noted).
- Tests for refresh failure, corrupt cache, concurrent lookup during swap,
  the parent-domain and allow-list rules.
- Memory use reported for the full real feeds.

## Out of scope
DNS blocklists, paid feeds, looking anything up online per message.
