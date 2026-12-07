# Scalemail architecture

Course project "Securing e-mail against common and modern attacks": a mail
server (Postfix, Dovecot) with our own filtering gateway. This document is the
contract between the parts. Read it before changing anything.

## What runs

```
Internet ─25/587─> postfix ──milter──> gateway ──gRPC──> remote plugins (plugin-llm)
                      │  ^                │
                      │  └─10025──────────┤ release from quarantine
                      v                   ├─ SQLite (GORM) + quarantine directory
                   dovecot (IMAP 993)     └─ HTTP API + web UI (login, roles)
```

All services are containers on one network, 10.77.0.0/24 (`compose.yaml`):
postfix .10, dovecot .11, gateway .20. The lab (`compose.lab.yaml`) adds a DNS
server .53 with the zones `corp.test` (ours), `partner.test` (legitimate
sender, .30) and `evil.test` (attacker, .66, which also serves inert web
pages), a stand-in RDAP server .40, and generates certificates and DKIM
keys. The optional page checker is .22 (profile `pagecheck`). `make lab-up`, `make lab-smoke`, `lab/dc <compose args>`.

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
| `internal/campaigns` | Campaign clustering for the console | 18 |
| `web/` | React front end | 8 |
| `lab/`, `eval/`, `cmd/replay` | Scenarios, corpus replay, measurements | 9 |
| `internal/plugins/domainage`, `cmd/lab-rdap` | Domain age (RDAP), lab RDAP server | 14 |
| `internal/plugins/pagecheck`, `cmd/plugin-pagecheck` | Page check as a remote plugin | 14 |
| `internal/posture`, `internal/plugins/reports` | Domain posture checks, DMARC and TLS reports | 21 |
| `cmd/gateway/main.go`, `lab/gateway.yaml`, `compose*.yaml` | Wiring | shared, see below |

State: packages 0 to 3 and 5 to 7 are merged; `make lab-smoke` covers them.

"Frozen" means: do not change it inside a work package. If the contract is
wrong or lacks something, stop and report what is needed and why.

Shared wiring files are touched by several packages. Keep each change there to
the few lines your package needs (a blank import, a config entry, a compose
service) so that parallel work merges cleanly.

## The plugin contract

`proto/scalemail/plugin/v1/plugin.proto` is the authority; `internal/core`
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
  `LLM`, `DLP`, `EXTRACT`, `DOMAIN` (domain age), `PAGE` (page check),
  `BLOCK` (blocklist). Declare every rule in `PluginInfo.Rules`.
- `Title` is one line for a list; `Evidence` says what matched. Both are plain
  text and may contain attacker-controlled data: never treat them as markup.
- `Action` asks for at least quarantine or rejection regardless of the total.
  The pipeline honours it only if the plugin entry has `allow_blocking: true`.

### Annotations

Key/value facts about the message, namespaced by family: `auth.spf`,
`auth.dkim`, `auth.dmarc`, `auth.from_domain`, `llm.model`, `llm.verdict`,
`domain.age.min_days`, `domain.newest`, `page.fetched`, `page.final_host`.
Later plugins and `when` expressions may read them.
`topic.account` (heuristics: account mail, see below), `trust.sender`,
`trust.reason` (trust plugin), `blocklist.entries` (the IDs of the blocklist
entries a message matched, comma-separated), `lang.script`, `lang.guess`,
`lang.covered` (heuristics, see Languages). Later plugins and `when`
expressions may read them; a missing key reads as `""`. Remote plugins
cannot set `auth.*`, `trust.*`, `blocklist.*` or `lang.*`, so a later stage
can rely on them (`lang.covered` opens the LLM gate).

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
   unless `allow_blocking`, drop `header:`, `auth.*`, `trust.*` and
   `blocklist.*` annotations from remote plugins.
4. After each phase, stop early if the score has reached the reject threshold
   or a finding demands rejection. Remaining plugins are recorded as skipped.

Verdict: the disposition for the score (`accept` below `tag`, then `tag`,
`quarantine`, `reject`), raised to the strongest honoured `Action`.

Direction: outbound if the SMTP client logged in, otherwise inbound.

What the milter does with the verdict:

| Disposition | SMTP result | Extra |
|---|---|---|
| accept | deliver | adds `X-Scalemail-ID`, `-Score`, `-Verdict` and `header:` annotations; removes such headers if the sender supplied them |
| tag | deliver | same, and prefixes the subject with `[SUSPICIOUS]` |
| quarantine | accepts, then discards | raw message stored by `core.QuarantineStore`; release re-injects through postfix:10025 |
| reject | `550 5.7.1` with the message ID, no rule details | |
| tempfail | `451 4.7.1` | |

Every message, whatever the verdict, is passed to `core.Recorder`.

If the gateway is down Postfix defers mail (`milter_default_action = tempfail`).

## API and web UI

`api/openapi.yaml` is the contract. Login and roles are described in
"Authentication and roles" below. POST, PUT, PATCH and DELETE must carry an
`X-Requested-With` header (any value) or a JSON body, and are refused when the
browser reports a cross-site request or when `Origin` does not match `Host`;
the `Host` header must be an IP address, `localhost` or a name in
`listen.allowed_hosts`. API answers carry `Cache-Control: no-store`; the
console is served under a strict Content-Security-Policy. `gateway -seed N`
fills the database with made-up messages, including hostile subjects and
names, for front-end work.

### Console languages

The console speaks English (the source) and Russian, through i18next and
react-i18next with the texts bundled in `web/src/i18n/locales/`: nothing is
fetched and interpolation is plain replacement, so the CSP stays as it is.
The choice is kept in the browser (`localStorage`, key `scalemail-lang`),
else taken from `navigator.languages`, else English; the server stores
nothing. Rule IDs, plugin names, config keys, server error strings and data
from messages or operators are shown as they are. The campaign sentence is
built in the console from the campaign's fields; the API's English
`description` is the fallback.

To add a language:

1. Copy `web/src/i18n/locales/ru.ts` to `<code>.ts` and translate it. Type it
   as `Translation<...>` with the language's plural categories (those of
   `new Intl.PluralRules("<code>").resolvedOptions().pluralCategories`), so a
   missing or extra key is a type error.
2. Add one line to `LANGUAGES` in `web/src/i18n/index.ts`:
   `<code>: { name: "<name in that language>", resources: <code> }`.

`pnpm typecheck` and `src/i18n/i18n.test.ts` then check the keys, the plural
forms, the interpolation values and that no value is empty.

## Authentication and roles

The `auth:` block of the gateway configuration chooses the mode.

- `mode: none`: no login, every request acts as an administrator named
  `anonymous`. The gateway refuses to start in this mode unless
  `listen.http` is on loopback or `allow_insecure_no_auth: true` is set. The
  lab uses it (`lab/gateway.yaml`): the listener is `0.0.0.0` inside the
  container but compose publishes it on the host's loopback only.
- `mode: local`: users and sessions in the database (`users`, `sessions`,
  `audit_entries`, SQLite or PostgreSQL through GORM). This is what
  `deploy/gateway/config.example.yaml` documents.

Roles. Each role includes the one above it in the table.

| Role | May |
|---|---|
| Observer | read everything: messages, statistics, rules, plugins, feeds, policy, company context |
| Operator | also release and delete quarantined mail, edit and reset the company context, add, edit and delete blocklist entries, start a domain posture check, read the audit log |
| Administrator | also manage users |

Every user may change their own password. The server enforces the roles in
one place: `routeAccess` in `internal/api/auth.go` maps every route to the
least role it needs, and a route without an entry needs an administrator. A
test checks that every registered route has an entry and that
`api/openapi.yaml` documents the same role as `x-min-role` on each
operation, with 401 and 403 answers. No session gives 401, too low a role
gives 403. The console hides what a role may not do, but that is only
convenience.

Passwords. 12 to 256 characters, not the user name, no composition rules.
Hashed with argon2id (19 MiB, 2 iterations, 1 thread, 16-byte salt, 32-byte
key, the OWASP baseline); the parameters are stored with each hash, so they
can be raised later and old hashes are replaced at the next login.
Verification is constant-time, and a login with an unknown or disabled name
verifies a dummy hash, so the answer time does not tell which names exist.
Every failure gets the same answer, "wrong user name or password".

Sessions. `POST /api/auth/login` creates a random 256-bit session ID; only
its SHA-256 is stored. The cookie `scalemail_session` is `HttpOnly`,
`SameSite=Strict`, `Path=/`, and `Secure` when the request came over TLS or
`auth.cookie_secure: true`. A session ends after `idle_timeout` without use
(default 2h) or `max_lifetime` after login (default 12h). A login replaces
any session the browser had. Logout deletes the session. Changing a password
(one's own or by an administrator), changing a role or disabling a user ends
every session of that user; changing one's own password then starts a new
session for the browser that asked. Expired sessions are deleted every 10
minutes. The CSRF rules above apply to login and logout too.

Throttling. Failed logins are counted per user name and per client address.
After 5 failures the next attempt must wait 30 s, then twice as long after
each further failure, up to 15 minutes; the answer is 429 with
`Retry-After`. A successful login clears the count of its user name. The
client address is the TCP peer, or, when the peer is listed in
`auth.trusted_proxies`, the nearest address in `X-Forwarded-For` that is
not a trusted proxy. Without `trusted_proxies` behind a proxy, every client
shares the proxy's address and one person's failures slow down everybody.

Users and the audit log are under Administration in the console (Users for
administrators, Audit log for administrators and operators).
`GET /api/audit` lists, newest first: logins (success, failure, throttled;
never the password, and the attempted name only when such an account
exists, since people type passwords into the name field), logouts, own
password changes, quarantine release and delete, company context updates
and resets, blocklist additions, changes and deletions, manual domain
posture checks, and every user
management action (create, role change, disable, enable, password reset,
delete), each with user, time, action, target (message ID, user name,
`context`, the blocked address or domain, or the checked domain), result and client address. The
newest `auth.audit_keep` entries are kept (default 100000, 0 keeps all).
Actions from the command line are recorded as `(cli)`. Passwords, hashes
and session IDs are never logged.

An administrator cannot delete their own account or disable themselves, and
nobody can delete, disable or demote the last enabled administrator (the
check runs in the same database transaction as the change).

First administrator. There is no default account and no default password.
Create one with the gateway binary, which reads the password from the
terminal (twice, not echoed) or from the first line of stdin, never from
the command line:

```
gateway -config /etc/scalemail/config.yaml user add NAME --role admin
# in the compose deployment:
docker compose exec gateway /usr/local/bin/gateway -config /etc/scalemail/config.yaml user add NAME --role admin
```

`user list`, `user passwd NAME`, `user role NAME ROLE`, `user disable NAME`,
`user enable NAME` and `user delete NAME` do the rest. They work whatever
the mode is, so the administrator can be created before switching to
`mode: local`.

Exposing the console. The gateway speaks plain HTTP. Before the listener is
reachable from another network, put a reverse proxy that terminates TLS in
front of it, set `auth.cookie_secure: true` (the gateway cannot see that the
browser used HTTPS), add the proxy's public name to `listen.allowed_hosts`,
and list the proxy in `auth.trusted_proxies`. Publish only the proxy's port.

Limits. No multi-factor authentication, no single sign-on or LDAP, no
password reset by e-mail (an administrator sets a new password). Login
throttling lives in memory: a restart clears the counts, and several gateway
instances would count separately. Sessions are not bound to a client address
or browser. Raw message downloads (`/api/messages/{id}/raw`) need a session
like every other API route.

The console lists messages, quarantine, campaigns, rules and plugins as
filterable tables; a row opens in a side panel whose state is in the URL
(`?id=`, `?campaign=`, `?rule=`, `?plugin=`). Messages and Quarantine share one filter bar (search,
direction, rule, minimum score; verdict on Messages, held, released or
deleted on Quarantine).

Campaigns (`GET /api/campaigns?since=`, `GET /api/campaigns/{id}`,
`internal/campaigns`, console page Campaigns) group related mail of a window
without a model. Input: the messages that were tagged, quarantined or
rejected, and accepted ones with a scoring finding (at most the 2000
newest). Messages are linked when they share a From address, a link's
organisational domain or a normalised subject (lower case, reply prefixes,
words with digits and punctuation removed, at least three words left);
linked messages form one campaign. Flagged single messages that nothing
links are grouped by their exact set of scoring rules. Not linking keys,
on purpose: the sender's organisational domain (one attacker domain, a
mail provider or a compromised host would chain unrelated lures), domains
the company context lists (a spoofed partner address must not pull in the
partner's real mail) and a short list of shared platforms (Google,
Microsoft, Dropbox and the like). Accepted mail links only by sender and
link domain and only joins a campaign through a flagged message; groups of
accepted mail alone are not listed. Each campaign carries counts per
verdict (got through = delivered plus tagged), distinct recipients, first
and last sighting, senders, sender and link domains, up to three subjects
cleaned to one line, the rules fired, technique flags derived from rules,
artifacts and annotations (QR code, PDF link, HTML attachment, archive,
look-alike of which listed domain, new domain, DMARC or SPF failure,
indicator feed, page check and others) and a one-sentence description
built from these facts. The list is ranked by mail that got through, then
size. The ID hashes the first key of the campaign's oldest message, so it
stays while the campaign grows in the window. Senders, domains and
subjects are attacker-written: every address and host name passes a
syntax check, and the console shows them as text, link domains defanged,
and links only to its own pages.

`GET /api/stats/problems?since=` lists enabled plugins with errors in the
window (with the latest error text, clipped), a p95 of at least half their
timeout or a failed health check, and feeds whose last refresh failed. The
console polls it every minute for the last hour: a red Problems card at the
top of the overview (only when there is a problem) and red counts on
Plugins and Feeds in the sidebar. The overview also shows the top three
campaigns of its window when there are any.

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

## Domain age and page check

Two plugins that look outside the message. Both are optional.

### domain-age (built-in, phase `network`)

For the registrable domain of the From address, the envelope sender,
Reply-To and every URL and domain artifact, it asks the registry's RDAP
server (RFC 9082/9083) when the domain was registered. The server for each
TLD comes from the IANA bootstrap file (`bootstrap_url`, kept on disk and
downloaded again weekly) or from `servers` (TLD or suffix to base URL),
which also serves TLDs missing from the bootstrap and the lab's `.test`.

- Findings: `DOMAIN-NEW-SENDER` for the sender's domains and
  `DOMAIN-NEW-LINK` for other domains (a link to the sender's own domain
  does not count twice). One finding per rule, for the youngest domain;
  the evidence names all young domains, their registration date, age and
  where they appeared. Default scores: under 7 days 5 (tags on its own),
  under 30 days 3, under 90 days an info finding. A score above 9 is
  refused, and the shipped entries set `max_score: 8`, so domain age alone
  never quarantines.
- Also: annotations `domain.age.min_days` and `domain.newest`, attributes
  `registered` and `age_days` on the domain artifacts, metrics `lookups`,
  `cache_hits`, `unknown`, `no_server`, `skipped`, `capped`, `latency_ms`.
- Never looked up: own, service and partner domains of the company
  context, `skip_domains`, IP hosts, reserved names (`.test`, `.example`,
  `.local`, `.onion`, ...) unless `servers` names them.
- Limits: `max_lookups` RDAP requests per message (default 8, sender
  domains first, then links in order; cache hits are free), a per-lookup
  timeout, a `budget` for the whole message well below the plugin timeout,
  256 KiB per answer, 3 redirects. One request per domain is in flight at a
  time (singleflight); a lookup the message stops waiting for still fills
  the cache. HTTP 429 stops requests to that RDAP server for its
  Retry-After (one registry's limit does not stop the others).
- Cache: registration dates 30 days, "no answer" 6 hours, errors 10
  minutes, in memory (LRU) and in a JSON file. Not in the gateway database:
  a built-in plugin gets only its settings from the registry, and SQLite's
  single connection belongs to the recorder.
- Unknown is not suspicious: no RDAP answer gives no finding. About 170
  ccTLDs publish no RDAP server in the IANA bootstrap (among them `.de`,
  `.ru`, `.cn`, `.jp`, `.io`, `.co`, `.eu`, `.ch`, `.it`, `.es`, `.us`); there
  is no WHOIS fallback.
- Privacy: each lookup tells the TLD's registry which registrable domain we
  are interested in, never the URL, the address or the recipient.

### pagecheck (remote plugin, phase `expensive`, off by default)

`cmd/plugin-pagecheck` fetches the pages behind links and inspects them
statically. It is a separate container (`deploy/plugin-pagecheck`, compose
profile `pagecheck`) because it is the one component that connects to
servers chosen by attackers. This is a deliberate exception to the rule
below that no plugin fetches URLs; it applies only when the operator
enables the plugin.

- When: inbound mail below the reject threshold
  (`direction == "inbound" && score < 20`), not only mail that already
  looks suspicious: a plain GET does not consume a properly built one-time
  link (those need a second step), and mail clients and other scanners
  preview links anyway.
- Which links: up to `max_urls` (5), each URL once, at most 2 per host;
  links from QR codes and attachments first, then links whose text asks to
  sign in, verify or view a document, then links on domains domain-age
  found new, then the rest. Never own, service, partner or `skip_domains`
  links, never unsubscribe links (List-Unsubscribe, or "unsubscribe" in the
  link text or path), the one common link whose GET has an effect.
- How: GET only, no cookies, no JavaScript, no form submission, the user
  part of a URL dropped, a browser-like User-Agent that names neither the
  organisation nor the recipient. http and https on ports 80 and 443, 5
  redirects, 1 MiB per page, 5 s per page, 8 s per message, HTML and text
  only. A page is fetched once per hour whatever the number of recipients.
- SSRF protection: the plugin resolves the host itself, refuses the name
  if any address is loopback, private, link-local, CGNAT, multicast,
  reserved or metadata (169.254.169.254) or an IPv6 equivalent, dials the
  checked address (not the name, so DNS rebinding cannot redirect it), and
  checks the socket address again just before connect. Every redirect hop
  goes through the same path. `allow_private_cidrs` exists only for the
  lab network and logs a warning; link-local stays refused even then.
- Findings: `PAGE-FAKE-CAPTCHA` (7: a captcha imitation, by wording or
  widget class names, without a real captcha script from Google, hCaptcha
  or Cloudflare, plus a clipboard write in script or Win+R, Ctrl+V or
  terminal steps), `PAGE-PASTE-AND-RUN` (6: the same steps without the
  captcha dressing), `PAGE-CREDENTIAL-FORM` (5; 6 when the form posts to
  another domain; 7 when the page names the organisation, a listed service
  or partner, or a well-known brand on a host that is not theirs; nothing
  on listed or brand domains, or on the sender's own domain when it passed
  DMARC and is not new), `PAGE-DOWNLOAD-SCRIPT` (5: HTML smuggling),
  `PAGE-REDIRECT-CHAIN` (2: a redirect or meta refresh to another
  organisation or an IP address). A page that does not load gives nothing;
  an empty or script-only page is counted in `page.unknown`, never called
  benign. Annotations `page.fetched`, `page.final_host`; the gateway entry
  caps the plugin at 9.
- External scripts are not fetched unless `fetch_scripts` is set (then at
  most 2 from the page's own host, same rules). Without it, a fake captcha
  whose clipboard code is in an external file is found only when its text
  also gives the run steps.
- Optional model judgement (`llm.enabled`, default off; any
  OpenAI-compatible endpoint such as Ollama, never an API key): only the
  final host, redirect hosts, title, visible text (4000 characters) and a
  form summary are sent, as an untrusted block apart from the operator's
  facts. A page whose text addresses a model gets `PAGE-LLM-INJECTION` (3)
  and is not sent. The answer is strict JSON; `PAGE-LLM-PHISHING` adds at
  most `max_score` (4). Answers are cached by content hash; metrics
  `tokens_in`, `tokens_out`, `cost_usd`, `llm_latency_ms`.
- Side effects that remain: the sender sees a request from the gateway's
  address and learns that the mail was scanned, and a page can show a
  scanner different content than a person (by address, User-Agent or
  time), so a clean page proves nothing.
### AiTM phishing (measurement)

Adversary-in-the-middle phishing (Evilginx) puts a reverse proxy on a
look-alike domain: the victim sees the real login page, served through the
proxy, and the proxy captures the session after MFA. The gateway only sees
the mail, not the TLS session, so mail filtering can reduce delivered lures
but cannot defeat this attack. `eval/results/aitm.md` measures how far it
gets: an inert stand-in proxy (`cmd/lab-aitm`, lab only, captures nothing)
on phishing hosts in the lab DNS, lure mails (`lab/aitm/`) sent under four
configurations (static only, plus domain age, plus the page check, plus the
LLM), and a table of which evasion defeats which stage. The short version:
the page check catches a plain proxied login page, but a page whose form is
built by JavaScript, source cloaking of the scanner, a human-check gate and
a page armed after delivery each defeat it. `make lab-aitm` runs the matrix;
`lab/scenarios/19-aitm-proxy.sh` is the best case for the demo. The real
defence is origin-bound authentication (passkeys/FIDO2).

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
`bank-change`, `payment`. Phrases of every language pack (see Languages),
on the folded text; a word like "password" alone does not count. The lab
gate for the LLM (and the example configuration's) is

```
(score >= 3 || annotations["topic.account"] != ""
  || (direction == "inbound"
      && (has("url") || has("qr") || has("attachment"))))
&& score < 20 && annotations["trust.sender"] != "true"
```

(one line in the YAML), so wording-only account phishing reaches the
model, and so does any inbound mail that gives the reader something to act
on (a link, a QR code or an attachment), in any language: with the
attacker on an aged domain the narrower gate missed 13 of 99 lab attacks
that the model catches (`eval/results/gate-comparison.md`). `eval/run.sh` uses the same gate
since task/22; corpus runs before it used `score >= 3 and score < 20`.

The LLM input carries, besides the `auth` results, a `sender` object
(From domain, which context lists it is on, direction, authenticated
submission) and a `relation` for every link (`sender`, `own`, `service`,
`partner`, `trusted` or `none`). For mail that reached the model without a
finding to speak of (static score below `scores.account_gate`: through the
account topic or the link, QR code or attachment clause), from an
authenticated sender listed in the context whose links all stay on its own
organisational domain, a phishing or fraud verdict adds at most
`scores.consistent_account_max` (3) and a suspicious one nothing, so the
model alone cannot tag it. A change of bank details is never
capped.

## Languages

Most checks do not read words and work the same in any language:
authentication, look-alike and IDN domains, link text that names another
host, QR codes, attachment types and encrypted archives, HTML smuggling,
display-name spoofing of listed people, indicator feeds, the page check's
captcha and clipboard detection, and the domain age. What depends on the
language is the wording: urgency (HEUR-URGENCY), the account topic, paste
and run instructions, callback phishing, an archive password in the text,
instructions to a filter in hidden text, and the LLM plugin's injection
screening.

**Detection.** `internal/textlang` counts letters per Unicode script over
the subject and the visible body text (URLs, addresses, tags and entities
removed) and, for Latin and Cyrillic text, decides the language from stop
words and characteristic letters (ы, э, ё, ъ against і, ї, є, ґ). It
prefers no answer to a wrong one: fewer than 12 letters give no script,
Cyrillic needs 24 letters and Han, kana or Hangul 6 characters for a guess,
and a Latin guess needs a clear lead in stop words. A text where no script
has 60 % of the letters is `mixed`, and each script with at least 20 % is
judged on its own. Heuristics write the result for every message, trusted
senders included:

| Annotation | Values |
|---|---|
| `lang.script` | `latin`, `cyrillic`, `han`, `kana`, `hangul`, `arabic`, `hebrew`, `greek`, `devanagari`, `thai`, `other`, `mixed`; absent for a few letters |
| `lang.guess` | `en`, `ru`, `uk`, `zh`, `ja`, `ko`, `de`, `fr`, `es`; absent when unsure |
| `lang.covered` | `true` when the languages found have phrase packs, `false` when some part is in a language without one (a guessed language without a pack, a script no pack reads, or 200 or more letters of an unknown Latin or Cyrillic language); absent when the text is too short to tell |

`lang.*` is reserved for built-in plugins (see Annotations). The console
shows `lang.guess` as a badge in the message view.

**Phrase packs** (`internal/plugins/heuristics/pack_*.go`). Each pack has a
fold, the urgency phrases, the eight account topics with the same keys as
English, paste and run wording, callback wording, the archive password
phrase and the machine words of hidden text. A rule runs every pack over
the text folded for it and reports which pack matched in the evidence; the
score does not change with the language.

| Pack | Fold | Thickness |
|---|---|---|
| `en` | look-alike letters inside Latin words made Latin, lower case | the reference set; unchanged by task/22 |
| `ru` | Latin look-alikes inside Cyrillic words made Cyrillic, lower case, ё as е | every topic, urgency, paste and run, callback (₽, руб.), archive password, machine words; endings matched with `\p{L}*`; measured on the tuned and held-out samples |
| `uk` | as `ru` | thinner: fewer phrases per topic, no callback wording; written from the Russian scenarios, measured only on the held-out samples |
| `zh` | white space removed, full-width Latin made half-width | thinner: Simplified and Traditional key phrases matched as substrings; 立即 and 紧急 alone are too common in marketing to count much |

Go's `\b` knows only ASCII letters, so Cyrillic patterns start and end on
an explicit non-letter. Russian patterns skip a match that contains the
word не or ни ("не нужно вводить пароль"), which also loses a few real
lures that contain a negated clause. The LLM plugin's injection patterns
have Russian, Ukrainian and Chinese versions, and the page check's paste
and run and captcha wording has Russian and Chinese alternatives.

**The model as the fallback.** Wording rules only know the phrases in
their packs: on held-out Russian and Chinese samples the packs alone caught
4 of 12 attacks (`eval/results/multilingual-static.md`). So the gate sends
every inbound message that carries a link, a QR code or an attachment to
the model, whatever its language and even at score 0 (still never for a
trusted sender or a message rejected anyway). `lang.covered` stays as an
annotation for narrower gates where model calls are costly. The prompt says that the mail may be in any
language and that the answer stays English: keys, verdict and categories
as written, details in English. The answer parser refuses a translated
verdict.

The cost is one model call per such message. On mail like the SpamAssassin
and Nazario corpora, which is almost all English, it adds close to nothing;
for an organisation that receives a share `u` of its inbound mail in
uncovered languages, of which a share `l` carries a link, QR code or
attachment and a share `b` is below the old gate, the extra calls are about
`u * l * b` of inbound mail. With `u = 10 %`, `l = 70 %` and `b = 80 %`
that is 5.6 % of inbound mail, on top of the gated share. Before turning
the clause on, measure it on a sample of real mail, offline:

```
go test ./lab/attacks -run TestGateCost -v -args -gate-dir DIR
```

which runs the static stages over every message in DIR (files or mbox)
and counts the calls of the gate before and after the language clause,
per `lang.*` value.

**Adding a pack.** Write `pack_xx.go` with the fold, the phrases and the
eight topic keys; add it to `packs` in `packs.go` and the language to
`textlang.Languages` if the detector does not know it; add near misses to
`packs_test.go`, injection patterns to `injectionPacks` in the LLM plugin
with business-mail negatives in `injection_i18n_test.go`, and samples to
`lab/attacks` with a held-out set written after the pack is frozen.

**Limits.** Short texts get no guess and so no `lang.covered`, and a short
lure in an uncovered language does not open the gate by language alone.
In a mixed text, a part under 20 % of the letters is not judged.
Transliterated Russian ("parol", "vash akkaunt") is Latin text in no
pack's words. Text inside images is not read (QR codes are). The negation
guard is a regular expression, not a parser. The ru, uk and zh packs were
written and tuned on the lab's own fictional samples (see
`eval/results/multilingual-static.md` for the held-out numbers), not on real
mail.

## Blocklist

Operators block a sender they have seen enough of: one address, or a domain
with all its subdomains. The list lives in the database (`blocklist_entries`)
and is edited under Policy, Blocklist, or from a message (Block sender).

Entries. Each entry has a kind (`address` or `domain`), a value, an action
(`reject`, the default, or `quarantine`), a note of at most 300 characters,
an optional expiry, who added it and when, and a hit count with the time of
the last hit. Values are stored normalised: lower case, internationalised
domains in their ASCII (punycode) form; the console shows the Unicode form
next to it. `<a@b>`, `mailto:a@b`, `@b` and `*.b` are accepted as input. A
domain entry covers its subdomains: `evil.test` matches `mail.evil.test`
but not `notevil.test`. At most 10000 entries; a pasted list adds at most
1000 values at once and reports the ones it skipped.

Validation. Invalid values, public suffixes (`co.uk`, `github.io`) and bare
top-level domains get 400. The organisation's own domains, and addresses in
them, get 409 and cannot be blocked at all: that would stop the
organisation's own mail. A domain that is, covers or lies under a trusted,
partner or service domain of the company context gets 409 with
`needs_force`; an administrator may repeat the request with `force`, an
operator cannot (403). An address at a partner domain needs no force:
blocking one compromised mailbox of a supplier is the normal use. A value
already listed gets 409 with the ID of the existing entry.

The plugin. `blocklist` is built in and runs first in the cheap phase,
without network. It checks the envelope sender and every address in the
`From`, `Sender` and `Reply-To` headers (a header that does not parse is
searched for address-shaped text; at most 50 addresses per field). A match
is one finding `BLOCK-SENDER` (critical, score 5) whose evidence names each
field, address and entry, with the action `reject` if any matched entry
says reject, otherwise `quarantine`. The matched entry IDs go to the
annotation `blocklist.entries`; the console links the finding to them. The
plugin only adds findings, so it never lowers a score.

`allow_blocking: true` is set on its entry in `lab/gateway.yaml` and
`deploy/gateway/config.example.yaml`. Without it the pipeline drops the
finding's action and a match only adds 5 points, which tags at most: a
blocklist that does not block. Giving this plugin the right is safe because
the list is written by the operators, never derived from message content.

Early stop. A reject match stops the pipeline after the cheap phase (see
"Pipeline rules"): the network and expensive plugins are recorded as
skipped, so no SPF or DNS lookup, feed check, RDAP query, page fetch or
model call is made for a blocked sender. The milter answers
`550 5.7.1 Message rejected, reference <ID>` during the SMTP dialogue, the
same neutral text as every rejection; the reason is only in the console.
A quarantine match does not stop early: the message is held anyway, and
the later stages still record what else is wrong with it.

Snapshot and hits. The plugin reads an in-memory snapshot of the active
entries (two maps, one lookup per address and one per parent domain),
replaced as a whole after every change through the API. Every 30 seconds
the gateway compares a cheap fingerprint of the table (count, highest ID,
sum of versions) and reloads only if another instance changed it. Hits are
counted in memory and written in one batch every 10 seconds and at
shutdown, never once per message; a failed write keeps them for the next
batch. Expired entries stop matching at once, stay in the list as expired,
and are deleted by the retention job (`-retention-days`, default 30) that
long after their expiry.

Outbound mail. Messages from a logged-in SMTP client (submission) are not
checked, so a user cannot be cut off by a stale entry. The plugin setting
`check_outbound: true` checks them too.

Spoofing. The envelope sender and the `From` header are claims. Blocking an
address stops mail that claims it, including mail an attacker forges to
look like it came from someone else, and it stops nothing that uses another
address. A block is a tool against a sender that keeps writing from the
same address or domain, not proof of who sent a message; authentication
(SPF, DKIM, DMARC) is what tells forged from genuine.

Configuration. An optional `blocklist:` list in the configuration file
(value, and optionally kind, action, note, expires) is checked at start-up
like console entries (own domains and duplicates are refused) and kept in
the database with source `config`. The console shows these entries as from
the configuration file and offers no edit or delete for them; the API
refuses to change them (409). An entry removed from the file is removed
from the database at the next start; a console entry with the same value
as a file entry is taken over by the file.

API. `GET /api/blocklist` (search, kind, action, state active or expired,
source, cursor paging), `GET /api/blocklist/{id}` and
`GET /api/blocklist/lookup?value=` (up to 10 values; which entries would
match each) need an observer. `POST /api/blocklist`, `POST
/api/blocklist/bulk`, `PATCH /api/blocklist/{id}` and `DELETE
/api/blocklist/{id}` need an operator. Additions, changes and deletions are
audited with the value as target, failures included. Changes apply from the
next message, without a restart.

## Domain posture

Policy, Domain posture in the console. The gateway checks the DNS and the
mail servers of its own domains (`policy.local_domains` and the company
context's domains, at most 20) the way a receiver or an outside sender sees
them, and collects the DMARC aggregate and TLS reports other servers send
about them. `internal/posture` holds the checks, the scheduler and the
report store; `internal/posture/reports` the report parser;
`internal/plugins/reports` the plugin that hands report mail to it.

### Checks

Every check has a family, a name, a target, a status (`ok`, `info`, `warn`,
`fail`, `unknown`), a code with parameters, and where useful a hint, a
record to publish (name, type, value) and the raw records it read. Codes and
hints are translated by the console; the server sends no prose. A family's
tile shows its worst check; `info` and `unknown` are never problems.

| Family | What is checked | Not ok |
|---|---|---|
| `spf` | One `v=spf1` TXT record; syntax; the `all` term; the tree of `include`, `redirect`, `a`, `mx`, `exists`, `ptr` walked with the RFC 7208 limits (10 lookups, 2 void lookups), loop detection, depth 10, at most 60 queries; each `outbound_ips` address evaluated against it | none, several records, syntax, no `all`, `+all` or `?all`, missing include, loop, more than 10 lookups or 2 voids, an outbound address not authorised: fail. `~all`, `ptr`, one void lookup: warn |
| `dkim` | `<selector>._domainkey` of every `dkim-sign` entry: one record, syntax, key type and size, `t=y`, and the published public key compared with the signing key | none, several, syntax, revoked (`p=`), RSA below 1024 bits, a key that is not the signing key: fail. Below 2048 bits, testing: warn. The gateway passes only the public half of the key to the check |
| `dmarc` | One `v=DMARC1` record at `_dmarc`; `p`, `sp`, `pct`; `rua` URIs and, for a foreign rua domain, its `._report._dmarc` authorisation; alignment | none, several, syntax: fail. `p=none`, `sp=none`, `pct` below 100, no, bad or unauthorised `rua`: warn. Strict alignment: info |
| `mx` | MX records, each host's addresses, null MX | NXDOMAIN, a CNAME target, a host without address, null MX mixed with others: fail. No MX (A fallback): warn. Null MX: info |
| `tls` | Each MX host on port 25 with STARTTLS (EHLO, STARTTLS, QUIT; never MAIL FROM), at most two addresses per host, and every `endpoints` entry: handshake, certificate chain against the system roots plus `extra_ca_file`, name, expiry, TLS version | no STARTTLS, handshake or connection failure, invalid chain, wrong name, expired or under 7 days left, below TLS 1.2: fail. Under 21 days left: warn. An address the guard refuses: unknown |
| `mta_sts` | `_mta-sts` TXT record and `https://mta-sts.<domain>/.well-known/mta-sts.txt`: syntax, mode, `mx` patterns against the real MX hosts, `max_age` | bad record, several, fetch failure, invalid policy, an MX not covered: fail. No record, `mode: testing` or `none`, `max_age` under a day or over a year, wrong content type: warn |
| `tls_rpt` | `_smtp._tls` TXT record with a `rua` | bad record, several, no `rua`: fail. None: warn |
| `dnssec` | The resolver's AD bit for the domain, and `_25._tcp` TLSA records of the MX hosts matched against the presented certificate | information only: validated or not, DANE present or not. A TLSA set that matches nothing is fail, since DANE senders then refuse the MX |
| `ptr` | Reverse DNS of each `outbound_ips` address, confirmed by a forward lookup | none or not confirmed: fail |
| `dnsbl` | Each `outbound_ips` address in each `dnsbl_zones` zone; off unless zones are set | listed: fail. Refused or odd answers: unknown |

`ptr`, `dnsbl` and the `endpoints` are about the deployment, not one domain:
they run once per run and are shown under every domain.

Schedule. The first run starts 5 to 10 s after start-up, then every
`interval` (default 1h, at least 5m) with 5% jitter. Runs never overlap. A
domain's checks are bounded by `domain_timeout` (90s), a DNS query by 3 s
with one retry (TCP when the answer is truncated), a TLS probe by 15 s. An
operator can start a run of one domain or all of them
(`POST /api/posture/check`, audited as `posture.check`); a second request
within 15 s gets 429 with `Retry-After`, and one while a run is going gets
202. The API waits up to 20 s for the run and answers 200 when it finished.

History. The current result of every check is kept in `posture_checks`
with the time its status last changed. A status change is written to
`posture_changes` and logged: at warn level when the new status is warn or
fail, at info level when a check recovers. Changes, runs and reports are
kept 90 days and deleted by the retention job. `GET /api/stats/problems`
lists every check in warn or fail under `posture`, failures first, so the
dashboard and the nav dot show them.

What leaves the host. DNS queries to `resolver` (or the first nameserver of
`/etc/resolv.conf`); SMTP connections to the own MX hosts; TLS connections
to the configured endpoints; one HTTPS GET of the MTA-STS policy per
domain; and DNSBL queries only when `dnsbl_zones` is set, each of which
tells the zone operator the deployment's addresses. Nothing about messages
or users is sent.

Network safety. Every connection goes through a guard like the page
checker's, applied to the address actually dialled: loopback, private,
link-local, CGNAT, multicast and other special addresses are refused unless
listed in `allow_private_cidrs`; 169.254.0.0/16, fe80::/10 and
fd00:ec2::254 (cloud metadata) are refused even then. The MTA-STS fetch
follows no redirect, needs a valid certificate and reads at most 64 KiB;
SMTP replies are read with at most 1024 bytes per line and 64 lines per
reply. DNS answers are at most 4096 bytes over UDP.

### Reports

Report addresses (`posture.reports.addresses`, the `rua=` of the DMARC
record and of the `_smtp._tls` record) receive mail like any other address.
The `reports` plugin (phase `network`, after `auth`, inbound only) looks at
mail addressed to one of them, extracts the report and queues it for the
store. It never adds findings or score; its annotations are
`reports.status` (`accepted`, `ignored`, `error`), `reports.error`,
`reports.kind` (`dmarc`, `tlsrpt`), `reports.org`, `reports.id`,
`reports.domain` and `reports.authenticated`. With `deliver: false` it
also sets `reports.discard` when every recipient is a report address, and
the milter discards the message after it is recorded; otherwise the mail is
delivered to the mailbox as usual. `reports.*` annotations can only come
from built-in plugins.

Formats. DMARC aggregate reports (RFC 7489) as XML, `.xml.gz` or `.zip`;
TLS reports (RFC 8460) as JSON or `.json.gz`, recognised by content type,
file name and magic bytes.

Limits. Reports are hostile input: anybody can send one. At most 32 MIME
parts at nesting depth 4; an attachment at most 5 MiB after transfer
decoding; the report at most 10 MiB after decompression, read through a
limit so a gzip or zip bomb stops at the cap; a zip archive at most 16
entries, counted from the end-of-central-directory record before the
archive is opened; one gzip member. The XML decoder is strict, refuses any
DOCTYPE (no entities, so no billion laughs) and reads the report as a
stream; at most 20000 records or failure details are kept and the report is
marked truncated. A report that breaks a limit gets `reports.status=error`
and the mail is delivered all the same.

Storage. A report is stored only when its domain (`policy_published` or
`policy-domain`) is an own domain or a subdomain of one, once per
organisation and report ID (a repeat is ignored). Each report keeps the
report mail's DMARC result: `authenticated` is true only when the mail
passed DMARC. Forged reports are possible: anybody can send a report that
claims good or bad numbers for our domain. They are stored and shown,
marked unauthenticated, so the numbers of a page are only as good as the
reporters behind them.

Aggregation (`GET /api/posture/{domain}/reports?since=7d|30d|90d`). DMARC:
messages, pass and fail per day, per source address (with reverse DNS,
looked up with a short budget, and marked as ours when it is one of
`outbound_ips`), per reporter, dispositions, and the report list. TLS:
successful and failed sessions, failures by result type and receiving MX,
and the report list. `GET /api/posture/{domain}/reports/{id}` is one report
with its records. All posture reads need an observer; starting a check
needs an operator.

### Configuration

```yaml
posture:
  enabled: true              # default true when policy.local_domains is set
  interval: 1h               # at least 5m
  domain_timeout: 90s
  resolver: 10.77.0.53:53    # empty: /etc/resolv.conf
  outbound_ips: [10.77.0.10] # SPF evaluation, PTR, DNSBL
  endpoints:
    - {host: mail.corp.test, port: 587, starttls: smtp}  # smtp, imap or none
  extra_ca_file: /certs/ca.pem
  allow_private_cidrs: [10.77.0.0/24]
  ehlo_name: gateway.corp.test
  dnsbl_zones: []
  reports:
    addresses: [dmarc-reports@corp.test, tlsrpt@corp.test]
    deliver: true
```

Report addresses need an enabled `reports` plugin entry; start-up fails
otherwise. The lab runs all of it against its own DNS, CA and MTA-STS host
(`corp-www`, which serves the policy over HTTPS with a lab certificate);
`lab/scenarios/21-posture.sh` breaks SPF, sends reports and a decompression
bomb, and restores the zone on exit.

## Collection: monitor mode, traps and the raw archive

For running Scalemail as a honeypot that collects real mail
(`deploy/vps`, `HONEYPOT=yes`):

- **`policy.mode: monitor`** records every verdict as computed but delivers
  every message, with `X-Scalemail-Mode: monitor`; nothing is rejected or
  held. The stored disposition is the would-be one, the record carries
  `monitored`, and the console shows a Monitor badge. `enforce` (default)
  carries verdicts out.
- **`policy.trap_recipients`** lists addresses nobody legitimate writes
  to (`user@domain`, `@domain`, `!user@domain` to exclude one). Inbound mail
  whose recipients all match gets the annotation `trap=true`, set by the
  engine before any plugin runs; plugins can neither set nor clear it. The
  console filters on it.
- **`archive`** keeps the raw bytes of every processed message as
  `YYYY/MM/DD/<id>.eml` (0640, written atomically) with a sidecar
  `<id>.json` (envelope, verdict, annotations, findings), pruned by
  `max_bytes_total` and `max_age`. Operators download a message from the
  console (`GET /api/messages/{id}/archive`).
- **`eval/collect`** exports the stored records (and with `-with-raw` the
  archive) as a labelled dataset skeleton; **`eval/replay`** runs archived
  mail through the pipeline again offline, reusing the recorded network
  findings unless asked to query again.
- Quarantine releases go only to `policy.local_domains`; the gateway never
  generates bounces.
- plugin-llm's `daily_limit` (`usd`, `tokens`) stops model calls for the
  rest of the UTC day once reached; mail goes on without the model.

**Disclosure.** With the DeepSeek backend, the text of every message that
reaches the LLM gate is sent to an external service (`api.deepseek.com`).
`deploy/vps/README.md` states this for the operator; `LLM_BACKEND=ollama`
keeps the model on the owner's own machine.

## Security rules for all code

- Everything in a message is attacker-controlled: headers, file names, URLs,
  text. Bound sizes and counts, never build shell commands, paths or SQL from
  it, never render it as HTML.
- The LLM sees attacker text. Its output is parsed as strict JSON, can only
  add score, and is capped by `max_score`.
- No plugin makes a network request to a host named in a message (no fetching
  of URLs, no unshortening). DNS lookups for mail authentication are the
  exception, and so is the optional pagecheck plugin, under the rules in
  "Domain age and page check". domain-age asks registries about domains
  but never contacts the domain itself.
- Secrets (API keys, DKIM private keys) come from files or the environment,
  never from the repository, and are never logged.
- Containers run as an unprivileged user where the software allows it.

## Conventions

- Go 1.26, module `scalemail`. Logging with `log/slog`, structured, no message
  bodies in logs. Errors wrapped with `%w`. `context.Context` first.
- New dependencies are fine when they save real work; prefer maintained,
  pure-Go libraries (the gateway is built with `CGO_ENABLED=0`).
- Tests next to the code, fixtures in `testdata/` as `.eml` files. Table
  tests. `make test` must pass. Changes to mail flow must keep
  `make lab-smoke` passing.
- Comments say why, not what. English everywhere.
- Small commits with a one-line summary of the change; do not push.
