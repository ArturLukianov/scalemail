You are working on Scalemail, a mail filtering gateway written in Go for a
university course project. Read `docs/architecture.md` first: it is the
contract, and the paths marked frozen there must not be changed. If the
contract blocks you, stop and report what is missing instead of changing it.
Work only in the paths this task names. Finish with `make test` passing and a
short report: what you built, what you decided, what is left open.

# Task 7: store, quarantine and REST API

## Goal
Keep every processed message with its findings, hold quarantined mail, and
serve the API in `api/openapi.yaml`, which is the contract with the front end
(task 8). Do not change the specification without reporting it.

## Build
- `internal/store`: GORM models and queries behind an interface. SQLite
  through a pure-Go driver (github.com/glebarez/sqlite, the gateway is built
  without cgo) and PostgreSQL through gorm.io/driver/postgres, selected by
  `database.driver`. No raw SQL that works on one of them only; where that is
  unavoidable (percentiles, time buckets) compute in Go. Schema migration at
  start-up. Tables for messages, findings, artifacts, plugin runs with their
  metrics, and quarantine entries. Indexes for the list filters.
  Implements `core.Recorder`.
- What is stored: envelope, headers, subject, sizes, score, verdict,
  findings, artifacts (text artifacts cut to 4 KiB), plugin runs, and a
  plain-text body excerpt of at most 64 KiB. The raw message is kept for
  quarantined mail only.
- `internal/quarantine`: implements `core.QuarantineStore`. Raw messages as
  files named by message ID under `quarantine.dir`, mode 0600, written
  atomically. `Release` sends the stored message to `quarantine.reinject`
  over SMTP with the original envelope and marks it released; `Delete`
  removes the file and marks it deleted. Both are idempotent and safe against
  two clicks at once. A retention setting deletes held mail and old records
  after a number of days.
- `internal/api`: handlers for every path in the specification on the
  standard library router, JSON errors, request size limits, sensible
  timeouts. State-changing requests must carry `Content-Type:
  application/json` or a custom header so a web page in the user's browser
  cannot trigger them cross-site; no CORS headers. Responses carry
  `X-Content-Type-Options: nosniff` and a strict Content-Security-Policy.
  The raw download is always an attachment.
- Serving the front end: files from an `embed.FS` under `/`, with fallback to
  `index.html` for client-side routes. Until task 8 lands, embed a
  placeholder page.
- Wiring in `cmd/gateway/main.go`: open the store, start the HTTP listener on
  `listen.http`, hand the recorder and quarantine to the pipeline if it
  exists (task 1), otherwise leave a clear seam.
- A command `gateway -seed N` or a test helper that fills the database with
  N plausible messages, for front-end work and screenshots.

## Acceptance
- Store tests run against SQLite always and against PostgreSQL when
  `TEST_POSTGRES_DSN` is set; state how you ran the second.
- Handler tests for every path, including filters, paging, 404 and 409.
- Release and delete tested against a fake SMTP server.
- Responses validate against the specification (use a validator in tests).

## Out of scope
Authentication (the listener is loopback-only by design), the front end.
