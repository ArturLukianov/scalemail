# Mailgate architecture

Course project "Securing e-mail against common and modern attacks": a mail
server (Postfix, Dovecot) with our own filtering gateway. This document is the
contract between the parts. Read it before changing anything.

## What runs

```
Internet ─25/587─> postfix ──milter──> gateway ──gRPC──> remote plugins (plugin-llm)
                      │  ^                │
                      │  └─10025──────────┤ release from quarantine
                      v                   ├─ SQLite (GORM) + quarantine directory
                   dovecot (IMAP 993)     └─ HTTP API + web UI, loopback only
```

All services are containers on one network, 10.77.0.0/24 (`compose.yaml`):
postfix .10, dovecot .11, gateway .20. The lab (`compose.lab.yaml`) adds a DNS
server .53 with the zones `corp.test` (ours), `partner.test` (legitimate
sender, .30) and `evil.test` (attacker, .66), and generates certificates and
DKIM keys. `make lab-up`, `make lab-smoke`, `lab/dc <compose args>`.

## Repository layout and who owns what

| Path | Contents | Owner (work package) |
|---|---|---|
| `proto/`, `gen/` | Plugin contract and generated code (`make proto`) | 0, frozen |
| `internal/core` | Shared types and interfaces | 0, frozen |
| `internal/config` | Configuration schema | 0, frozen |
| `internal/plugins` | Registry of built-in plugins | 0, frozen |
| `internal/pluginrpc` | gRPC client and server for `core.Plugin` | 0, frozen |
| `internal/pipeline` | Engine, scoring, policy | 1 |
| `internal/milter` | Milter front end | 1 |
| `internal/plugins/extract`, `.../normalize` | Extractors and normalizers | 2 |
| `internal/plugins/auth`, `.../dkimsign` | SPF, DKIM, DMARC; signing | 3 |
| `internal/plugins/heuristics` | Phishing heuristics | 4 |
| `internal/plugins/trust` | Trusted senders (`trust.sender`) | 13 |
| `internal/plugins/ioc`, `internal/feeds` | Indicator feeds | 5 |
| `internal/plugins/llm`, `cmd/plugin-llm` | LLM analyzer as a remote plugin | 6 |
| `internal/store`, `internal/quarantine`, `internal/api` | GORM store, quarantine, REST API | 7 |
| `web/` | React front end | 8 |
| `lab/`, `eval/`, `cmd/replay` | Scenarios, corpus replay, measurements | 9 |
| `cmd/gateway/main.go`, `lab/gateway.yaml`, `compose*.yaml` | Wiring | shared, see below |

State: packages 0 to 3 and 5 to 7 are merged; `make lab-smoke` covers them.

"Frozen" means: do not change it inside a work package. If the contract is
wrong or lacks something, stop and report what is needed and why.

Shared wiring files are touched by several packages. Keep each change there to
the few lines your package needs (a blank import, a config entry, a compose
service) so that parallel work merges cleanly.

## The plugin contract

`proto/mailgate/plugin/v1/plugin.proto` is the authority; `internal/core`
mirrors it in Go. A plugin implements

```go
type Plugin interface {
    Info() PluginInfo
    Process(ctx context.Context, m *Message) (Delta, error)
}
```

and must be safe for concurrent use, must honour `ctx`, and must not modify
the message. It returns a `Delta`: new or replaced artifacts, annotations,
findings and metrics. A plugin never decides the fate of a message.

Built-in plugins register in `init` with `plugins.Register(id, factory)` and
are linked by a blank import in `cmd/gateway/main.go`. Remote plugins are any
gRPC server for `PluginService`; in Go, wrap a `core.Plugin` with
`pluginrpc.Serve`.

### Roles and phases

Roles are a convention; the API is the same. Phases run in this order, plugins
inside a phase in configuration order.

| Phase | Role | Examples |
|---|---|---|
| `extract` | Take artifacts out of the message | MIME parts, URLs, attachments, QR codes |
| `normalize` | Canonical form of artifacts | IDN/punycode, lower-casing, confusables |
| `cheap` | Analysis on local data | heuristics, DLP patterns |
| `network` | Analysis needing DNS or cached remote data | SPF/DKIM/DMARC, indicator feeds |
| `expensive` | Costs money or seconds | LLM, sandbox |

### Artifacts

Analyzers should work from artifacts and `m.Header()`, not parse the body
again. Conventions:

| Type | `Value` | `Location` | `Attrs` |
|---|---|---|---|
| `text` | decoded text of one body part, at most 256 KiB | `body.plain`, `body.html` (tags stripped) | `truncated=true` if cut |
| `url` | URL as written | `body.plain`, `body.html`, `attachment:<name>`, `qr:<name>` | `text` = visible link text for HTML links |
| `domain` | host name | where it came from, e.g. `header.From`; for a host taken from a URL, the URL's own location | `url` = the URL it came from |
| `email` | address | `header.From`, `header.Reply-To`, `header.Return-Path`, `envelope.from`, `body` | `display_name` |
| `ip` | address | `envelope.client`, `header.Received` | |
| `attachment` | file name | `attachment` | `content_type`, `size`, `sha256`, `detected_type` |
| `hash` | `sha256:<hex>` | `attachment:<name>` | |
| `qr` | decoded payload | `attachment:<name>` or `body.inline` | |

Attributes the extractors and the normalizer set beyond this table (see
`internal/plugins/extract` and `internal/plugins/normalize` for all of them):

- `text` at `body.html`: `hidden_text` (text hidden from the reader by
  styling, up to 4 KiB), `forms` and `password_fields` (counts).
- `attachment`: `detected_ext`, `type_mismatch=true`, `disposition`,
  `unnamed=true`, `embedded=true` (inside a forwarded message).
- `url`: `tag` (HTML element), `hidden=true`, `obfuscated=true` (written
  defanged, e.g. `hxxp://`), `effective` (the URL to analyse when it differs
  from what was written).
- `ip`: `scope` (public, private, loopback, ...), `hop` for Received headers.
- From `normalize-idn`, on `domain`, `url` and `email`: `ascii` (punycode
  form), `skeleton` (look-alike characters folded: `paypa1` and Cyrillic
  `раураl` both give `paypal`), and `host` or `domain`.
  `normalize.Domain`, `URL`, `Email` and `Skeleton` are exported so other
  plugins can bring their own data (protected names, feeds) to the same form.

`Normalized` is empty until a normalizer sets it; use `Artifact.Canonical()`
to read. To replace an artifact a plugin returns it with the same `ID`. The
pipeline assigns IDs (`a1`, `a2`, ...) and sets `Source`.

### Findings and scoring

Modelled on ModSecurity anomaly scoring.

- A finding has a rule ID, a severity and a score. Score 0 means the default
  for the severity: notice 2, warning 3, error 4, critical 5. `info` never
  scores. Negative scores are treated as 0: no plugin can lower the total.
- Rule IDs are `FAMILY-NAME` in upper case. Families: `AUTH`, `HEUR`, `IOC`,
  `LLM`, `DLP`, `EXTRACT`. Declare every rule in `PluginInfo.Rules`.
- `Title` is one line for a list; `Evidence` says what matched. Both are plain
  text and may contain attacker-controlled data: never treat them as markup.
- `Action` asks for at least quarantine or rejection regardless of the total.
  The pipeline honours it only if the plugin entry has `allow_blocking: true`.

### Annotations

Key/value facts about the message, namespaced by family: `auth.spf`,
`auth.dkim`, `auth.dmarc`, `auth.from_domain`, `llm.model`, `llm.verdict`,
`topic.account` (heuristics: account mail, see below), `trust.sender`,
`trust.reason` (trust plugin). Later plugins and `when` expressions may read
them; a missing key reads as `""`. Remote plugins cannot set `auth.*` or
`trust.*`, so a later stage can rely on them.

Annotations named `header:<Name>` ask the milter to add that header to a
delivered message (`header:Authentication-Results`, `header:DKIM-Signature`).
Honoured for built-in plugins only.

### Metrics

Numbers stored with the plugin run. The LLM plugin reports `tokens_in`,
`tokens_out`, `cost_usd`, `latency_ms` and `cache_hit`.

## Pipeline rules (package 1 implements, everybody relies on)

For each enabled plugin in phase order:

1. Skip it if `when` is false. `when` is an [expr](https://expr-lang.org)
   expression over: `score` (int), `direction` (`"inbound"`/`"outbound"`),
   `authenticated` (bool, SASL login present), `annotations` (map),
   `has(type)` (artifact of that type exists), `fired(rule_id)`.
2. Run it with its `timeout`. On error or timeout apply `on_error`: `ignore`
   records the error and continues; `tempfail` ends with a temporary failure.
3. Apply the delta: assign artifact IDs and `Source`, set `Finding.Plugin`,
   clamp scores, cut the run's total to `max_score` if set, drop `Action`
   unless `allow_blocking`, drop `header:`, `auth.*` and `trust.*`
   annotations from remote plugins.
4. After each phase, stop early if the score has reached the reject threshold
   or a finding demands rejection. Remaining plugins are recorded as skipped.

Verdict: the disposition for the score (`accept` below `tag`, then `tag`,
`quarantine`, `reject`), raised to the strongest honoured `Action`.

Direction: outbound if the SMTP client logged in, otherwise inbound.

What the milter does with the verdict:

| Disposition | SMTP result | Extra |
|---|---|---|
| accept | deliver | adds `X-Mailgate-ID`, `-Score`, `-Verdict` and `header:` annotations; removes such headers if the sender supplied them |
| tag | deliver | same, and prefixes the subject with `[SUSPICIOUS]` |
| quarantine | accepts, then discards | raw message stored by `core.QuarantineStore`; release re-injects through postfix:10025 |
| reject | `550 5.7.1` with the message ID, no rule details | |
| tempfail | `451 4.7.1` | |

Every message, whatever the verdict, is passed to `core.Recorder`.

If the gateway is down Postfix defers mail (`milter_default_action = tempfail`).

## API and web UI

`api/openapi.yaml` is the contract. The listener has no login and is published
on the host's loopback only. POST, PUT and DELETE must carry an `X-Requested-With`
header (any value) and are refused when the browser reports a cross-site
request or when `Origin` does not match `Host`; the `Host` header must be an
IP address or `localhost`. `gateway -seed N` fills the database with made-up
messages, including hostile subjects and names, for front-end work.

## Company context

`core.OrgContext` describes the organisation: name, own domains, people
(name, address, role), partners and services (name, domains, note),
procedures (topic, text) and free notes. `internal/orgctx` validates it
(IDNA domains, addresses, control characters removed, per-field limits and
16 KiB in all; `GET /api/context` returns the limits) and keeps the value in
force.

- Sources: the `context:` block of the gateway configuration is the initial
  value (empty `domains` default to `policy.local_domains`). `PUT
  /api/context` replaces it, `DELETE` returns to the configuration value.
  The edited value and the last 20 versions are stored
  (`org_context_versions`); each change is logged as a summary, never the
  text. The console edits it under Policy, Company context.
- The pipeline takes one snapshot per message into `Message.Org`; remote
  plugins get it as `MessageContext.org`. Changes apply from the next
  message, without a restart. Plugins must work with an empty context.
- Heuristics add the context domains and people to the protected lists from
  their settings, and `HEUR-LOOKALIKE-PARTNER` flags look-alikes of partner
  and service domains. Derived data is rebuilt only when the revision
  changes.
- The LLM plugin sends the context as a separate "organisation profile"
  block (JSON, `max_profile_tokens`, procedures dropped from the end first)
  outside the untrusted e-mail block and outside the injection check. The
  prompt asks the model to treat mail consistent with the profile (listed
  own or service domains, authentication passes) as benign, and an unlisted
  or look-alike domain, failed authentication or a request that contradicts
  a procedure as a sign of phishing. A real password reset from a listed
  service is not flagged; a procedure is about being asked to send or type a
  password somewhere unlisted, not about automated reset links.
- Being listed never lowers a score or exempts a message. Everything in the
  context reaches the LLM backend, which may be an external service, so it
  must not contain secrets.

### Trusted domains

`trusted_domains` (`TrustedDomains` in Go) is a flat list of domains; each
covers its subdomains. A public suffix is refused. It is a whitelist with
three limits that always hold: no finding has a negative score, no plugin
decides the disposition, and a listed domain is never a bypass for forged
mail.

- **Sender trust** is decided by the built-in `trust` plugin, which runs in
  phase `network` after `auth` and sets `trust.sender=true` (and
  `trust.reason`) only when the message passed DMARC (`auth.dmarc=pass`)
  for a single From domain under a trusted domain, or is an authenticated
  submission (SMTP login) with a From address in an own domain. A trusted
  domain in From without that gives nothing; neither does DMARC `none`.
  Never list a domain where outsiders can get a mailbox (free mail, large
  shared SaaS senders): a DMARC pass there proves nothing about the person.
- **What a trusted sender skips:** the wording rules of the heuristics
  (`HEUR-URGENCY`, `HEUR-CALLBACK-PHONE`, `HEUR-CALENDAR-LURE`) and the
  account-topic annotation, and the LLM (the gate tests `trust.sender`, and
  the plugin itself returns without a call). This needs heuristics after
  `trust` in the configuration (phase `network`); placed in `cheap`,
  nobody is trusted yet and every rule runs, which fails safe.
- **What still applies in full:** indicator feeds, attachment rules
  (executables, scripts, HTML smuggling, archives), dangerous URL schemes,
  look-alike rules (look-alikes of trusted domains are flagged by
  `HEUR-LOOKALIKE-PARTNER`), and authentication failures.
- **Trusted links:** a link whose host is under a trusted domain is not
  counted by link-reputation rules (`HEUR-URL-REDIRECT` when the target is
  trusted, `HEUR-URL-SUSPICIOUS-TLD`, `HEUR-URL-SHORTENER`,
  `HEUR-URL-PUNYCODE`, `HEUR-LINK-TEXT-MISMATCH` when the target is trusted,
  the outside-link part of `HEUR-PDF-LINK-ONLY` and `HEUR-CALENDAR-LURE`),
  and the LLM sees it with the relation `trusted`. A trusted host that
  redirects elsewhere, or link text that shows a trusted domain over a link
  elsewhere, still counts. Skipping a rule only keeps it from adding; it
  never removes score that other evidence added.
- Own domains, services and partners keep their meaning above; listing a
  partner does not make it trusted.

### Account mail and the LLM gate

Heuristics set `topic.account` (a fact, no score) when the subject, the
opening of a body part, or two different phrases anywhere name an account
action: `reset`, `signin`, `code`, `expiry`, `verify`, `suspension`,
`bank-change`, `payment`. English phrases on the deconfused text; a word
like "password" alone does not count. The lab gate for the LLM is
`(score >= 3 || annotations["topic.account"] != "") && score < 20 &&
annotations["trust.sender"] != "true"`, so wording-only account phishing
reaches the model.

The LLM input carries, besides the `auth` results, a `sender` object
(From domain, which context lists it is on, direction, authenticated
submission) and a `relation` for every link (`sender`, `own`, `service`,
`partner`, `trusted` or `none`). For account mail that reached the model
only through the topic (static score below `scores.account_gate`), from an
authenticated sender listed in the context whose links all stay on its own
organisational domain, a phishing or fraud verdict adds at most
`scores.consistent_account_max` (3) and a suspicious one nothing, so the
model alone cannot tag it. A change of bank or payment details is never
capped.

## Security rules for all code

- Everything in a message is attacker-controlled: headers, file names, URLs,
  text. Bound sizes and counts, never build shell commands, paths or SQL from
  it, never render it as HTML.
- The LLM sees attacker text. Its output is parsed as strict JSON, can only
  add score, and is capped by `max_score`.
- No plugin makes a network request to a host named in a message (no fetching
  of URLs, no unshortening). DNS lookups for mail authentication are the
  exception.
- Secrets (API keys, DKIM private keys) come from files or the environment,
  never from the repository, and are never logged.
- Containers run as an unprivileged user where the software allows it.

## Conventions

- Go 1.26, module `mailgate`. Logging with `log/slog`, structured, no message
  bodies in logs. Errors wrapped with `%w`. `context.Context` first.
- New dependencies are fine when they save real work; prefer maintained,
  pure-Go libraries (the gateway is built with `CGO_ENABLED=0`).
- Tests next to the code, fixtures in `testdata/` as `.eml` files. Table
  tests. `make test` must pass. Changes to mail flow must keep
  `make lab-smoke` passing.
- Comments say why, not what. English everywhere.
- Small commits with a one-line summary of the change; do not push.
