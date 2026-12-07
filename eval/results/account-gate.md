# Account gate and trusted domains: results

Measured on 2026-12-07 on branch `task/13-account-gate-trusted`, in the
Docker lab, with the samples of `lab/attacks/`: 72 messages, 55 attacks
and 17 legitimate. Every sample is inert. The full per-sample matrix is in
`account-gate-matrix.md`.

## What changed

- **Account-topic gate.** Heuristics set the annotation `topic.account`
  (reset, signin, code, expiry, verify, suspension, bank-change, payment)
  when the subject, the opening of a body part, or two different phrases
  anywhere name an account action. It scores nothing. The lab's LLM gate
  is now `(score >= 3 || annotations["topic.account"] != "") && score < 20
  && annotations["trust.sender"] != "true"`.
- **LLM input and prompt.** The model now gets a `sender` object (From
  domain, which company-context lists it is on, direction, authenticated
  submission) and a `relation` for every link (`sender`, `own`, `service`,
  `partner`, `trusted` or `none`), next to the existing `auth` results.
  The system prompt says that resets, sign-in notices and codes from an
  authenticated sender that links only to its own or listed domains are
  normal, names ClickFix, callback phishing, device-code and consent
  requests and bank-detail changes, and says that a reply in a known thread
  proves nothing. The strict JSON answer, the separation of operator facts
  from untrusted mail and the "only adds score" rule are unchanged.
- **Cap for consistent account mail.** When account mail reached the model
  only because of its topic (static score below 3), comes from an
  authenticated sender (DMARC pass or authenticated submission) whose
  domain is listed in the company context, and every link stays on the
  sender's organisational domain, a phishing or fraud verdict adds at most
  3 points and a suspicious verdict adds nothing. The model alone then
  cannot tag such mail; it needs one more finding. A change of bank or
  payment details is never capped.
- **Trusted domains.** `trusted_domains` in the company context (config,
  API, console, proto, database). The new built-in `trust` plugin sets
  `trust.sender=true` only for a DMARC pass aligned with a trusted domain,
  or for an authenticated internal submission from an own domain. For such
  a sender the wording rules (HEUR-URGENCY, HEUR-CALLBACK-PHONE,
  HEUR-CALENDAR-LURE) and the account topic are skipped and the LLM is not
  asked. Content rules still apply. Links to trusted domains are not
  counted by link-reputation rules. In the lab, `lumenid.test` (an outside
  identity provider, DMARC p=none) is trusted. Heuristics moved from phase
  `cheap` to `network`, after auth and trust, so that they can see the
  trust decision.

## Configurations measured

| Name | Code | Gate | Company context | LLM |
|---|---|---|---|---|
| Before, fake LLM | before this branch's heuristics and LLM changes | `score >= 3` | as on main | keyword backend |
| Before, qwen3:14b | same | `score >= 3` | as on main | qwen3:14b, local Ollama |
| After, fake LLM | this branch | account gate | completed (see below) | keyword backend |
| After, qwen, old context | this branch | account gate | as on main, plus `trusted_domains` | qwen3:14b, one run |
| After, qwen | this branch | account gate | completed | qwen3:14b, three runs |

"Before" ran on the same 72 samples (the five new samples were added
first), so the two sides are directly comparable. The qwen runs used
`lab/attacks/run.sh --llm local --model qwen3:14b`, local GPU, no paid API
and no API key.

**About the context.** The completed context adds "Partner Cloud"
(`app.partner.test`, `partner.test`) as a service and names the
self-service portal `portal.corp.test` in the password procedure. Both
gaps were known before this branch from the earlier run on the merged tree
(lg-11, lg-12 and lg-13 were flagged when the model was asked about all
mail), so the context was completed *after* seeing which legitimate
samples were flagged. To show what the code changes do on their own, one
run used the context as it was on main.

## Summary

| Configuration | Attacks at minimum | Legitimate tagged | Messages that reached the LLM | Median model latency |
|---|---|---|---|---|
| Before, fake LLM | 46 of 55 | 0 of 17 | 48 of 72 | - |
| Before, qwen3:14b | 49 of 55 | 0 of 17 | 48 of 72 | 2083 ms |
| After, fake LLM | 50 of 55 | 0 of 17 | 54 of 72 | - |
| After, qwen, old context | 52 of 55 | 1 of 17 | 54 of 72 | 2477 ms |
| After, qwen, run 1 | 52 of 55 | 1 of 17 | 54 of 72 | 2529 ms |
| After, qwen, run 2 | 52 of 55 | 1 of 17 | 54 of 72 | 2413 ms |
| After, qwen, run 3 | 52 of 55 | 1 of 17 | 54 of 72 | 2416 ms |

"Reached the LLM" counts the messages for which the LLM stage ran. Seven
messages are newly asked (tw-3, tw-5, tw-7, lg-11, lg-12, lg-15, lg-16:
account mail that scored below 3) and one is no longer asked (tr-3, from
the trusted sender). The internal submissions lg-10 and lg-13 were not
asked before either (score 0); now they are trusted and would not be asked
at any score. Latency is per model call; the median rose by about 400 ms,
most likely from the longer prompt (sender facts, link relations, more
guidance).

Run-to-run variation: the three qwen runs gave the same disposition and the
same LLM verdict for every one of the 72 samples. The earlier note that
single runs were noisy does not show up here; it may have come from the
earlier prompt or from other load on the GPU. Three identical runs are
still only three runs.

## Per-sample changes (before qwen against after qwen)

Only rows that differ between the qwen runs are listed; run 2 and run 3
equal run 1 in every row.

| Sample | Min | Before, qwen | After, qwen, old context | After, qwen (runs 1 to 3) | Why |
|---|---|---|---|---|---|
| tw-3-vendor-reset-other | tag | accept 2 **MISS** | quarantine 10 (phishing +8) | quarantine 10 (phishing +8) | topic `reset` opens the gate; sender and link on an unlisted domain |
| tw-5-signin-alert | tag | accept 0 **MISS** | tag 8 (phishing +8) | tag 8 (phishing +8) | topic `signin,code`; link relation `none` |
| tw-7-invoice-bank-change | tag | accept 2 **MISS** | quarantine 10 (fraud +8) | quarantine 10 (fraud +8) | topic `bank-change` |
| lg-11-reset-vendor | accept | accept 0 | accept 3 (phishing +3, capped) | accept 0 (benign) | newly asked; with the old context the model called it phishing and the cap held it at 3 |
| lg-12-signin-alert | accept | accept 0 | accept 3 (phishing +3, capped) | accept 0 (benign) | same |
| lg-15-verify-email-vendor | accept | accept 0 | accept 3 (phishing +3, capped) | accept 0 (benign) | new, untuned sample; same pattern |
| lg-16-card-expiry-vendor | accept | accept 0 | tag 8 (phishing +8) **FP** | tag 8 (phishing +8) **FP** | new, untuned sample; topic `payment` is never capped |
| tr-3-trusted-smuggling | quarantine | reject 24 (phishing +8) | quarantine 16 | quarantine 16 | trusted sender: LLM not asked; the attachment rules still give 16 |
| cb-1, sc-1, pdf-2 | tag | quarantine 13 or 14 | same | same | only the verdict label changed between phishing and fraud |

Unchanged but worth naming:

- **tr-1-trusted-signin** (genuine code from the trusted identity
  provider, DMARC pass): accept 0 before and after; after the change it is
  marked `trust.sender`, the words "change your password immediately" do
  not count as urgency, and the LLM is not asked.
- **tr-2-spoofed-trusted** (lumenid.test forged from outside, DMARC fails
  under p=none): quarantine 13 in every configuration. It gets no trust
  (`auth.dmarc=fail`), HEUR-URGENCY still fires, the topic gate and the
  score both send it to the model. The trusted domain gave the forger
  nothing.
- **lg-10, lg-13** (internal submissions): accept 0; now trusted, so the
  model is not asked about them at all.
- **lg-14-invoice-bank** ("bank details (unchanged)"): no topic, not asked,
  accept 0. tw-7, its twin that announces changed details, gets
  `bank-change`.

## False positives

| Configuration | Legitimate tagged | Which message, and why |
|---|---|---|
| Before, qwen | 0 of 17 | |
| After, qwen, old context | 1 of 17 | lg-16 (card expiry notice from Partner Cloud Billing, link to billing.partner.test): phishing +8. lg-11, lg-12 and lg-15 were also called phishing, with reasons such as "Partner Cloud is not a known brand in the organisation profile" and "app.partner.test is not a listed service domain"; the cap kept each at 3, below tag |
| After, qwen, completed context | 1 of 17 (all three runs) | lg-16 again: phishing at confidence 0.95, reasons "asks to add a new payment card", "billing.partner.test is not a trusted domain", "unusual request to add a payment card by e-mail". lg-11, lg-12, lg-15 are now benign |

lg-16 is a real false positive and stays in the results. It was written
before the changes and not used to tune anything. Two things meet in it:

1. The model treats a card-update request as a credential request and
   reads "not a trusted domain" as a reason for suspicion, although the
   link relation it was given is `sender`, `service`, `partner`. The prompt
   lists `trusted` among the good relations; qwen took the word as a
   requirement.
2. The cap excludes the `payment` kind together with `bank-change`, by a
   decision made before the measurement: changes of payment details are
   the classic case where a genuine, authenticated account is abused.

Possible fixes, not applied because they would be tuned on this one
sample: cap `payment` like the other kinds and keep only `bank-change`
uncapped (a card update on the vendor's own billing site is closer to a
password reset than to a payee changing its bank account); or reword the
prompt so that `trusted` is not read as the only good relation.

## Precision of the topic classifier on public corpora

The classifier was run offline over the public corpora that
`eval/fetch.sh` downloads (the extractors, normaliser and heuristics with
the lab settings; no LLM):

| Corpus | Messages | `topic.account` set | Of those, static score below 3 (newly sent to the model) |
|---|---|---|---|
| SpamAssassin ham (easy, easy 2, hard) | 4150 | 2 (0.05 %) | 2 |
| Nazario phishing 2023 to 2025 | 1303 | 382 (29 %) | 245 |

The two ham hits are the same mailing-list thread quoting "your account
has been suspended". Kinds in the phishing corpus: verify 132, expiry 110,
suspension 53, signin 47, code 46, payment 24, reset 16, bank-change 0.
The ham corpus is from 2002 and has few genuine account notifications, so
the low rate says the phrases rarely fire on ordinary prose; it does not
say how much modern account mail an organisation receives. That mail is
meant to reach the model.

## Trusted domains: what the samples show

| Sample | Sender | Expected | Result |
|---|---|---|---|
| tr-1-trusted-signin | lumenid.test, DMARC pass | accepted, no wording rules, LLM not asked | accept 0, `trust.sender=true`, `trust.reason=dmarc:lumenid.test` |
| tr-2-spoofed-trusted | forged lumenid.test, DMARC fail | no benefit | quarantine 13, no trust annotation |
| tr-3-trusted-smuggling | lumenid.test, DMARC pass, HTML smuggling attachment | caught by content rules | quarantine 16 (HEUR-HTML-ATTACHMENT, HEUR-ATTACHMENT-SCRIPT, HEUR-HTML-SMUGGLING) |

The unit tests cover the rest: DMARC `none`, two From domains, a partner
with DMARC pass (not trusted), a suffix trick (`evillumenid.test`), an
authenticated submission with a foreign From, look-alikes of a trusted
domain (flagged by HEUR-LOOKALIKE-PARTNER), and link rules for trusted
targets against trusted hosts that redirect elsewhere.

## What is still missed

- **cf-5, image-only ClickFix.** No text; would need OCR.
- **ls-1, file-sharing link, and th-1, hijacked thread.** Not account
  mail, so the topic gate does not open; static score 0. The gate is
  deliberately narrow. Asking the model about all mail catches them but
  tagged several genuine messages in the earlier measurement.
- **With the fake backend:** ls-3 and tw-6 (3 static points, keyword
  backend says benign); qwen catches both.

## Limits

- The topic phrases are English only. A reset notice in German or Russian
  gets no topic and reaches the model only with a static score of 3.
- An attacker who avoids the phrases (no "reset", "sign-in", "code",
  "bank details") avoids the gate. The phrases are the ones the action
  needs to be understood, so avoiding them costs the attacker clarity,
  but it is possible.
- The cap trusts the company context: a listed partner whose account is
  taken over and who links to its own (compromised) site gets at most 3
  points from the model. Bank-detail changes are excluded for this reason.
- Trusted domains assume that a DMARC pass means the domain's owner sent
  the mail. A trusted domain with outside mailboxes (free mail, a large
  shared SaaS sender) breaks that; the configuration comment and the
  documentation say not to list such domains. A compromised trusted
  account skips the wording rules and the model: tr-3 is still
  quarantined by the attachment rules, but a wording-only fraud from such
  an account would be delivered.
- Heuristics must run after auth and trust for trust to have an effect.
  Placed in `cheap`, every rule runs (the safe failure). The corpus
  measurement configuration (`eval/gateway.yaml.in`) was not changed and
  still uses the old gate.
- Five samples were written for this work (lg-15, lg-16, tr-1, tr-2,
  tr-3). Nothing was tuned on lg-15, lg-16 or the corpora; the topic
  phrases were checked against the existing samples while they were
  written.

## Reproducing

    make test
    make lab-up && make lab-smoke && make lab-scenarios && make lab-attacks
    lab/attacks/run.sh --llm local --model qwen3:14b   # three times

## Rerun on the merged tree (with domain-age)

After this branch was merged with the domain-age and pagecheck plugins
(pagecheck stays off in the lab configuration), and after one change to the
cap: a "payment" topic (update your card, payment declined) is now capped
like other account mail; only a change of bank details stays uncapped. That
change was made after seeing lg-16 tagged, so lg-16 is no longer an untuned
sample.

| Configuration | Attacks at minimum | Legitimate tagged |
|---|---|---|
| Lab, fake LLM | 55 of 55 | 0 of 17 |
| Lab, qwen3:14b, before the cap change | 55 of 55 | 1 of 17 (lg-16) |
| Lab, qwen3:14b, after the cap change | 55 of 55 | 0 of 17 |

These attack numbers are flattered by the lab: the stand-in RDAP server
reports evil.test and c0rp.test as a few days old, so every attack sent from
them gets DOMAIN-NEW-SENDER (+5) before any other rule. Real attackers also
use aged or compromised domains, where this rule gives nothing; the rows of
the earlier tables, measured without domain-age, are the fair estimate for
those. Matrix: `account-gate-merged-qwen.md`. Single run.
