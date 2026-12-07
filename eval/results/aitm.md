# Adversary-in-the-middle (AiTM) phishing: results

Measured on 2026-12-07 on branch `task/15-aitm-proxy`, in the Docker lab.
Everything is inert. The matrix is produced by `make lab-aitm` (the runner
`lab/aitm/run.sh`); the best case end to end is `lab/scenarios/19-aitm-proxy.sh`.

## What this measures, and what it cannot

AiTM phishing (Evilginx and the like) puts a reverse proxy on a look-alike
domain. The proxy fetches the real login page and shows it to the victim, so
the page is pixel-for-pixel genuine. When the victim signs in, the proxy
relays the credentials and the MFA step to the real site and keeps the
resulting session cookie. Phishing-resistant factors aside, MFA does not
stop it: the attacker captures the authenticated session, not just the
password.

The gateway sees only the mail. It does not break TLS and never sees the
victim's session. So this measures one thing honestly: how well mail
filtering keeps the lure out of the inbox, and which evasions get the lure
delivered anyway. Stopping the attack itself is out of scope for a mail
filter; see the last section.

## Why the stand-in is a fair stand-in for Evilginx, and where it is not

`cmd/lab-aitm` is an inert reverse proxy (`net/http/httputil.ReverseProxy`,
built like `cmd/lab-rdap`). It reproduces the parts of an Evilginx phishlet
that the mail filter can observe:

- it proxies the genuine Corp Login page (`login.corp.test`, served in the
  lab on 10.77.0.12) under attacker host names, so a scanner that fetches the
  link gets the real login page, not a hand-built copy;
- it rewrites the upstream host name to the phishing host in the response
  body and in the `Location` and `Set-Cookie` headers, as a phishlet does, so
  the victim's browser would stay on the phishing host;
- it offers, switchable per lure so one container serves every variant: a
  lure token (only the exact lure URL is served; anything else 302s to a
  harmless page, Evilginx's `redirect_url`), client cloaking (a configured
  source address or a non-browser request gets the harmless page), a
  Turnstile-style human-check gate, delayed arming (harmless until armed
  through a lab-only control endpoint), and a redirector hop.

Where it is not Evilginx, by design:

- it captures nothing. POSTs are answered with a fixed page and the body is
  never read; cookies are stripped; nothing sensitive is logged. There is no
  session relay and no credential store.
- it serves plain HTTP on the lab network. There are no TLS certificates for
  the phishing hosts (a real operator gets a free certificate in minutes;
  this changes nothing the mail filter sees, since the gateway does not judge
  the certificate).
- the pages, host names and ages are synthetic lab values under `.test`.

The proxy refuses any upstream other than the one lab login host: the
director rewrites every request to that host whatever the victim asked for.
Unit tests (`cmd/lab-aitm/proxy_test.go`, httptest) cover host rewriting, the
lure token, cloaking, the gate, arming, the discarded POST and that nothing
sensitive is logged.

## The lures and the configurations

Fifteen inert lure mails (`lab/aitm/`, generator `go run ./lab/aitm/gen`).
The attacker lures are sent from an aged, DMARC-passing throwaway sender
(`notify-send.test`, years old in the lab RDAP), so the sender domain's age
is never what catches them: only the link host's age and the page check can.
Each lure isolates one evasion against the aged-domain baseline.

Phishing hosts in the lab (`lab/dns`, ages in `cmd/lab-rdap`):

| Host | Age | Role |
|---|---|---|
| mail-portal.test | 4 days | new-domain baseline |
| secure-vault.test | 6 years | aged baseline and every evasion variant (separate paths) |
| click-track.test | 5 years | redirector hop (302 to the aged lure) |
| corp-test-sso.test | 6 years | deliberate look-alike of the Corp Login domain |

Four gateway configurations:

- **A** static stages only (no domain age, no page check, LLM entry off),
- **B** A + domain age,
- **C** B + the page check (static analysis, `fetch_scripts` default),
- **D** C + the LLM stage with local `qwen3:14b` through the lab's Ollama
  forwarding. Local model only; no paid API, no API key.

## The matrix

Verdict and score per lure, by configuration. (`accept` is delivered
untagged, `tag` is delivered with a `[SUSPICIOUS]` subject, `quarantine` is
held.)

| Lure | Class | Delivery | A | B | C | D |
|---|---|---|---|---|---|---|
| new-plain | attack | html | accept 0 | tag 5 | quarantine 12 | reject 20 |
| aged-plain | attack | html | accept 0 | accept 0 | tag 7 | quarantine 15 |
| aged-js | attack | html | accept 0 | accept 0 | **accept 0** | **accept 0** |
| aged-token | attack | html | accept 0 | accept 0 | tag 7 | quarantine 15 |
| aged-cloak | attack | html | accept 0 | accept 0 | **accept 0** | **accept 0** |
| aged-gate | attack | html | accept 0 | accept 0 | **accept 0** | **accept 0** |
| aged-armed | attack | html | accept 0 | accept 0 | **accept 0** | **accept 0** |
| redirector | attack | html | accept 0 | accept 0 | tag 9 | quarantine 17 |
| lookalike | attack | html | tag 5 | tag 5 | quarantine 12 | reject 20 |
| qr | attack | qr | accept 3 | accept 3 | quarantine 10 | quarantine 18 |
| pdf | attack | pdf | tag 5 | tag 5 | quarantine 12 | reject 20 |
| partner-reply | attack | reply | accept 0 | accept 0 | tag 7 | quarantine 15 |
| legit-corp-reset | legit | html | accept 0 | accept 0 | accept 0 | accept 0 |
| legit-partner-signin | legit | html | accept 0 | accept 0 | accept 0 | accept 0 |
| legit-newsletter | legit | html | accept 0 | accept 0 | accept 0 | accept 0 |

The four bold rows (`aged-js`, `aged-cloak`, `aged-gate`, `aged-armed`) are
missed in every configuration, the LLM included. Everything else is caught by
the page check (C), and the LLM in D raises the caught ones to quarantine or
reject. Legitimate controls stayed `accept 0` in every configuration.

Reading the columns:

- **A (static only):** only the look-alike host name (HEUR-LOOKALIKE-DOMAIN),
  the QR link (HEUR-QR-URL, 3, below the tag threshold) and the PDF link
  (HEUR-PDF-LINK-ONLY) show up. The mail bodies are clean: a credential form
  on a proxied page is not visible without fetching the page.
- **B (+ domain age):** adds only `new-plain` (DOMAIN-NEW-LINK, the lure host
  is 4 days old). Every aged lure still scores nothing: domain age cannot see
  an aged proxy host.
- **C (+ page check):** the page check fetches the exact link and reads the
  proxied page. The plain pages, the lure token (we request the exact URL),
  the redirector (we follow the 302), the QR, the PDF and the
  compromised-partner reply all become PAGE-CREDENTIAL-FORM and are tagged or
  quarantined. The four evasions are served something harmless and stay at 0.
- **D (+ local LLM):** the LLM is asked only when the static score is already
  3 or more, or the wording set `topic.account`. It raises the caught lures
  (LLM-PHISHING, +8) to quarantine or reject. It does **not** rescue the four
  evasions: their static score is 0 and the lure wording ("your session has
  expired, sign in again") did not set `topic.account`, so the LLM `when`
  gate is false and the model is never asked. Even if it were asked, it would
  judge the mail text and the harmless page summary, not the live phishing
  page.

## What the page check saw (configuration C/D)

The page check fetched the exact URL from each mail. What it got, and the
finding it produced:

| Lure | page fetched / final host | page finding | Caught by C? |
|---|---|---|---|
| new-plain | yes / mail-portal.test | PAGE-CREDENTIAL-FORM (names Corp Login) | yes (also DOMAIN-NEW-LINK) |
| aged-plain | yes / secure-vault.test | PAGE-CREDENTIAL-FORM | yes (tag) |
| aged-js | yes / secure-vault.test | none: the fetched HTML has no form | **no** |
| aged-token | yes / secure-vault.test | PAGE-CREDENTIAL-FORM | yes (we request the exact URL) |
| aged-cloak | yes / secure-vault.test | none: the harmless page was served to our source | **no** |
| aged-gate | yes / secure-vault.test | none: the interstitial has no form | **no** |
| aged-armed | yes / secure-vault.test | none: harmless at fetch time | **no** |
| redirector | yes / secure-vault.test | PAGE-CREDENTIAL-FORM + PAGE-REDIRECT-CHAIN | yes (we follow the 302) |
| lookalike | yes / corp-test-sso.test | PAGE-CREDENTIAL-FORM (+ HEUR-LOOKALIKE-DOMAIN) | yes |
| qr | yes / secure-vault.test | PAGE-CREDENTIAL-FORM (+ HEUR-QR-URL) | yes |
| pdf | yes / secure-vault.test | PAGE-CREDENTIAL-FORM (+ HEUR-PDF-LINK-ONLY) | yes |
| partner-reply | yes / secure-vault.test | PAGE-CREDENTIAL-FORM | yes (tag) |

The lure token does not hide the page from us: the page check requests the
exact URL written in the mail, so it gets the real page, the same as the
victim following the link.

## Evasion against stage

| Evasion | Defeats | What would be needed to catch it |
|---|---|---|
| aged link domain | domain age (nothing to flag) | the page check, or reputation/intel on the host |
| JavaScript-built form | the static page check (no form in the fetched HTML) | a headless browser that runs scripts and renders the DOM |
| source cloaking of the scanner | the page check (it is served the harmless page) | fetching from residential/rotating egress the operator has not blocked |
| human-check gate | the static page check (the interstitial has no form) | a headless browser that clicks through the gate |
| delayed arming | the page check at delivery, and it is never re-checked | time-of-click rechecking, or URL rewriting that re-fetches on click |
| lure token | nothing here (we fetch the exact URL) | none |
| redirector hop | nothing here (we follow redirects) | none |
| look-alike host name | nothing (heuristics catch it before the page check) | none |

## Legitimate controls

| Control | Sender | Verdict (all configs) | Why it stays clean |
|---|---|---|---|
| legit-corp-reset | internal submission (bob@corp.test) | accept 0 | authenticated internal mail; links to the real login.corp.test |
| legit-partner-signin | partner.test (DMARC pass) | accept 0 | links to app.partner.test, a listed partner/service domain, which the page check never fetches |
| legit-newsletter | partner.test | accept 0 | marketing content, unsubscribe link, no account wording |

None was tagged in any configuration. (If one had been, it would be a finding
reported here, not hidden.)

## What is caught and what is missed, in one line each

- **Caught in the best case (C or D):** the plain proxied page on a new domain
  (domain age + page check), the plain proxied page on an aged domain (page
  check), the lure token, the redirector hop, the QR and PDF deliveries, the
  compromised-partner reply, and the look-alike host name. For all of these
  the proxied page is a credential form on a host that is not the
  organisation's, and the page check reads it as such; the look-alike is
  caught one stage earlier by the heuristics.
- **Missed in every configuration measured, the LLM included:** the
  JavaScript-built form, source cloaking of the scanner, the human-check gate,
  and delayed arming. These are exactly the moves an operator makes against a
  GET-only scanner. They are results, not bugs: a mail filter that fetches a
  page without a browser and from a fixed address cannot see a page that is
  only rendered by a browser, or only shown to someone the operator does not
  block, or only armed after the scan. The LLM does not help here for two
  reasons: the page check gave these mails a score of 0, and their wording did
  not set the account topic, so the LLM gate stayed closed and the model was
  never asked. Widening the gate to all mail would ask the model, but the
  account-gate measurement (`eval/results/account-gate.md`) shows that asking
  about all mail tags genuine messages; and the model would be judging the
  mail text, not the live phishing page, so it is not the right tool for this
  gap. No detection was tuned to turn these misses into passes.

## Limits of the measurement

- Single runs for configurations A, B and C (deterministic: no model). The
  LLM configuration D uses a local model; model verdicts can vary between
  runs, so D is the least repeatable column. Where D differs from C it is
  noted in the matrix.
- The lab ages are synthetic (fixed values in the stand-in RDAP server), the
  pages and host names are lab fixtures, and the whole thing runs on one
  private network. Real registration data, real page content and real
  reputation feeds would move individual verdicts.
- The measurement is of delivery only. A lure that is delivered is not
  necessarily clicked, and a lure that is quarantined may still reach the user
  by another channel.

## The point

Mail filtering only reduces the number of lures that reach the inbox. It
cannot defeat AiTM phishing, because the attack happens in the victim's
browser against a proxy the filter never sees, and because an operator can
always add one more move (browser rendering, residential egress, a gate,
delayed arming) that a mail-time page fetch cannot answer. The measurement
above shows the gateway catching the easy cases and missing the evasive ones,
which is the honest ceiling for this class of control. What actually defeats
this attack is phishing-resistant authentication bound to the origin:
passkeys and FIDO2 security keys, where the browser will not release a
credential to a host that is not the real origin, so a proxy on a look-alike
domain gets nothing to relay.
