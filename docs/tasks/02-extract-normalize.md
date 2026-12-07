You are working on Scalemail, a mail filtering gateway written in Go for a
university course project. Read `docs/architecture.md` first: it is the
contract, and the paths marked frozen there must not be changed. If the
contract blocks you, stop and report what is missing instead of changing it.
Work only in the paths this task names. Finish with `make test` passing and a
short report: what you built, what you decided, what is left open.

# Task 2: extractor and normalizer plugins

## Goal
Take the data out of a message once, in canonical form, so analyzers work on
artifacts and never parse MIME themselves.

## Build
Built-in plugins under `internal/plugins/extract` and
`internal/plugins/normalize`, following the artifact conventions table in the
architecture document.

- `extract-mime`: walks the MIME tree (choose between
  github.com/jhillyerd/enmime and github.com/emersion/go-message and say why).
  Emits `text` artifacts for plain and HTML bodies (HTML reduced to visible
  text), an `attachment` artifact and a `hash` artifact per attachment, and
  the detected file type from magic bytes where it differs from the declared
  one. Emits `email` and `domain` artifacts for From, Reply-To, Return-Path,
  Sender and the envelope sender, and `ip` artifacts for the client and for
  Received headers.
- `extract-urls`: URLs from plain text and from HTML (`href`, `src`, form
  `action`), with the visible link text in `attrs.text` for HTML links; a
  `domain` artifact per distinct host. Also catches obfuscated forms such as
  `hxxp://` and `example[.]com`.
- `extract-qr` (optional, do it last): decodes QR codes in image attachments
  and inline images with a pure-Go library and emits `qr` artifacts, plus
  `url` artifacts when the payload is a URL.
- `normalize-idn`: for `domain`, `url` and `email` artifacts sets
  `Normalized`: lower case, no trailing dot, punycode decoded to Unicode
  (golang.org/x/net/idna), default ports and fragments removed from URLs. Adds
  `attrs.ascii` with the punycode form and `attrs.skeleton` with a
  confusable-folded form (digits and look-alike letters mapped, e.g.
  `paypa1` and `раураl` both to `paypal`) for look-alike detection later.
- Info-level findings (`EXTRACT-*`) for things worth showing but not scoring:
  malformed MIME, nesting too deep, limits reached.

Limits, all configurable with safe defaults: MIME depth, number of parts,
number of artifacts per type, text size, attachment size hashed.

Register each plugin, add blank imports to `cmd/gateway/main.go`, enable them
in `lab/gateway.yaml`.

## Acceptance
- Table tests with `.eml` fixtures in `testdata/`: multipart/alternative,
  nested forwards, base64 and quoted-printable bodies, non-UTF-8 charsets,
  RFC 2047 headers, HTML link whose text shows another domain, IDN and
  punycode domains, a broken message that must not panic.
- A fuzz test for each parser entry point (`go test -fuzz` runs for 30 s
  without a crash).

## Out of scope
Scoring anything. Fetching URLs or resolving names.
