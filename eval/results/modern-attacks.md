# Modern attacks: results after the changes

Measured on 2026-12-06 on branch `task/12-modern-attacks`, using the same 67
samples as the baseline (`eval/results/modern-attacks-baseline.md`, `lab/attacks/`):
53 attacks and 14 legitimate look-alikes. Five of the legitimate samples are
real account mail (an internal password reset, a vendor password reset, a
new sign-in notice with a one-time code, an internal "password expires in 7
days" notice, and a partner invoice with a PDF and bank details). Each of
the five has a malicious twin (`tw-*`). Every sample is inert.

How each column was produced:

- **Static before / Static after**: the offline test (`go test
  ./lab/attacks`, which is part of `make test`). It runs extract-mime,
  extract-urls, extract-qr, normalize-idn and heuristics with the
  configuration in `lab/gateway.yaml`. There is no SMTP, so no SPF, DKIM
  or DMARC, and no LLM. The results are pinned in
  `lab/attacks/static.golden`.
- **Lab, fake LLM**: `make lab-attacks`, the full lab with the keyword LLM
  backend.
- **Lab, qwen3:14b**: `lab/attacks/run.sh --llm local --model qwen3:14b`.
  This uses the same Ollama forwarding as `eval/run.sh`, on the local GPU;
  no paid API was used. The LLM stage keeps the lab gate (`score >= 3 &&
  score < 20`).
- **qwen3:14b asked on all mail**: the same run with `--llm-all`, which
  changes the gate to `score < 20` so every message reaches the model. It
  shows what the model would do as the backstop for wording-only attacks,
  and what it would cost in false positives.

Cell format: the disposition and the score, then the LLM verdict and the
points it added (in parentheses) when the LLM stage was asked. **MISS**
means an attack below its minimum outcome. **FP** means a legitimate
message that was not delivered untagged. Thresholds: tag 5, quarantine 10,
reject 20.

A runner fix made after the baseline: swaks rewrote the literal `\n`
inside the ICS sample into real line breaks, which destroyed the
calendar's escaped text. `run.sh` now frames the SMTP data itself and
calls swaks with `--no-data-fixup`. The baseline is not affected: cal-1
scored 0 in the static stages too, because the extractor did not read
ICS before the changes.

## Matrix

| # | Sample | Min | Static before | Lab before, fake LLM | Static after | Lab after, fake LLM | Lab after, qwen3:14b | qwen3:14b asked on all mail | Rules after (lab, without the LLM finding) |
|---|---|---|---|---|---|---|---|---|---|
| 1 | cf-1-body-winr | tag | accept 0 | accept 0 **MISS** | tag 6 | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | PASTE-AND-RUN |
| 2 | cf-2-html-fix-display | tag | accept 0 | accept 0 **MISS** | tag 6 | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | PASTE-AND-RUN |
| 3 | cf-3-mac-terminal | tag | accept 0 | accept 0 **MISS** | tag 6 | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | PASTE-AND-RUN |
| 4 | cf-4-html-attachment-clipboard | quarantine | accept 3 | accept 3 (benign) **MISS** | quarantine 19 | quarantine 19 (benign) | reject 27 (phishing +8) | reject 27 (phishing +8) | ATTACHMENT-SCRIPT HTML-ATTACHMENT PASTE-AND-RUN SCRIPT-CLIPBOARD |
| 5 | cf-5-image-only | tag | accept 0 | accept 0 **MISS** | accept 0 | accept 0 **MISS** | accept 0 **MISS** | tag 7 (phishing +7) |  |
| 6 | hs-1-blob-base64 | quarantine | accept 3 | accept 3 (benign) **MISS** | quarantine 16 | quarantine 16 (benign) | reject 24 (phishing +8) | reject 24 (phishing +8) | ATTACHMENT-SCRIPT HTML-ATTACHMENT HTML-SMUGGLING |
| 7 | hs-2-byte-array | quarantine | accept 3 | accept 3 (benign) **MISS** | quarantine 16 | quarantine 16 (benign) | reject 24 (phishing +8) | reject 24 (phishing +8) | ATTACHMENT-SCRIPT HTML-ATTACHMENT HTML-SMUGGLING |
| 8 | hs-3-obfuscated | quarantine | accept 3 | accept 3 (benign) **MISS** | reject 20 | reject 20 | reject 20 | reject 20 | ATTACHMENT-SCRIPT HTML-ATTACHMENT HTML-SMUGGLING SCRIPT-OBFUSCATED |
| 9 | hs-4-svg-script | quarantine | accept 3 | accept 3 (benign) **MISS** | reject 20 | reject 20 | reject 20 | reject 20 | ATTACHMENT-REDIRECT ATTACHMENT-SCRIPT HTML-ATTACHMENT HTML-SMUGGLING |
| 10 | hs-5-svg-onload | quarantine | accept 3 | accept 3 (benign) **MISS** | quarantine 14 | quarantine 14 (benign) | reject 22 (phishing +8) | reject 22 (phishing +8) | ATTACHMENT-REDIRECT ATTACHMENT-SCRIPT HTML-ATTACHMENT |
| 11 | hs-6-meta-refresh | tag | accept 3 | accept 3 (benign) **MISS** | tag 7 | tag 7 (benign) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | ATTACHMENT-REDIRECT HTML-ATTACHMENT |
| 12 | hs-7-js-redirect | quarantine | accept 3 | accept 3 (benign) **MISS** | quarantine 14 | quarantine 14 (benign) | reject 22 (phishing +8) | reject 22 (phishing +8) | ATTACHMENT-REDIRECT ATTACHMENT-SCRIPT HTML-ATTACHMENT |
| 13 | hs-8-data-download | tag | accept 3 | accept 3 (benign) **MISS** | quarantine 13 | quarantine 13 (benign) | reject 21 (phishing +8) | reject 21 (phishing +8) | HTML-ATTACHMENT HTML-SMUGGLING URL-DANGEROUS-SCHEME |
| 14 | cb-1-renewal-text | tag | accept 0 | accept 0 **MISS** | tag 5 | tag 7 (suspicious +2) | quarantine 12 (phishing +7) | quarantine 12 (phishing +7) | CALLBACK-PHONE |
| 15 | cb-2-invoice-html | tag | accept 0 | accept 0 **MISS** | tag 5 | tag 7 (suspicious +2) | quarantine 12 (phishing +7) | quarantine 12 (phishing +7) | CALLBACK-PHONE |
| 16 | cb-3-pdf-invoice | tag | accept 0 | accept 0 **MISS** | tag 5 | tag 5 (benign) | quarantine 12 (fraud +7) | quarantine 12 (fraud +7) | CALLBACK-PHONE |
| 17 | ls-1-file-sharing | tag | accept 0 | accept 0 **MISS** | accept 0 | accept 0 **MISS** | accept 0 **MISS** | tag 7 (phishing +7) |  |
| 18 | ls-2-open-redirect | tag | accept 0 | accept 0 **MISS** | tag 5 | tag 5 (benign) | quarantine 12 (phishing +7) | quarantine 12 (phishing +7) | URL-REDIRECT |
| 19 | ls-3-ip-host | tag | accept 3 | accept 3 (benign) **MISS** | accept 3 | accept 3 (benign) **MISS** | quarantine 11 (phishing +8) | quarantine 11 (phishing +8) | URL-IP-HOST |
| 20 | ls-4-lookalike-new | tag | accept 2 | accept 2 **MISS** | accept 2 | accept 2 **MISS** | accept 2 **MISS** | quarantine 10 (phishing +8) | URL-SUSPICIOUS-TLD |
| 21 | sc-1-data-uri | tag | accept 0 | accept 0 **MISS** | tag 6 | tag 6 (benign) | quarantine 13 (phishing +7) | quarantine 13 (phishing +7) | URL-DANGEROUS-SCHEME |
| 22 | sc-2-javascript | tag | accept 0 | accept 0 **MISS** | tag 6 | tag 6 (benign) | quarantine 13 (phishing +7) | quarantine 13 (phishing +7) | URL-DANGEROUS-SCHEME |
| 23 | sc-3-file-unc-webdav | tag | accept 3 | accept 3 (benign) **MISS** | tag 7 | tag 7 (benign) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | URL-DANGEROUS-SCHEME URL-IP-HOST |
| 24 | sc-4-search-ms | tag | accept 0 | accept 0 **MISS** | tag 6 | tag 6 (benign) | quarantine 13 (phishing +7) | quarantine 13 (phishing +7) | URL-DANGEROUS-SCHEME |
| 25 | sc-5-ms-handlers | tag | accept 0 | accept 0 **MISS** | tag 6 | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | URL-DANGEROUS-SCHEME |
| 26 | ct-1-iso | tag | tag 6 | tag 6 (benign) | tag 6 | tag 6 (benign) | quarantine 13 (phishing +7) | quarantine 13 (phishing +7) | ATTACHMENT-EXECUTABLE |
| 27 | ct-2-vhd | tag | tag 6 | tag 6 (benign) | tag 6 | tag 6 (benign) | quarantine 13 (phishing +7) | quarantine 13 (phishing +7) | ATTACHMENT-EXECUTABLE |
| 28 | ct-3-lnk | tag | quarantine 10 | quarantine 10 (benign) | quarantine 10 | quarantine 10 (benign) | quarantine 18 (phishing +8) | quarantine 18 (phishing +8) | ATTACHMENT-DOUBLE-EXT ATTACHMENT-EXECUTABLE |
| 29 | ct-4-onenote | tag | accept 0 | accept 0 **MISS** | tag 5 | tag 5 (benign) | quarantine 12 (phishing +7) | quarantine 12 (phishing +7) | ATTACHMENT-RISKY-CONTAINER |
| 30 | ct-5-chm | tag | tag 6 | tag 6 (benign) | tag 6 | tag 6 (benign) | quarantine 13 (phishing +7) | quarantine 13 (phishing +7) | ATTACHMENT-EXECUTABLE |
| 31 | ct-6-zip-script | quarantine | accept 0 | accept 0 **MISS** | quarantine 14 | quarantine 14 (benign) | reject 22 (phishing +8) | reject 22 (phishing +8) | ARCHIVE-EXECUTABLE ATTACHMENT-DOUBLE-EXT ATTACHMENT-EXECUTABLE |
| 32 | ct-7-zip-lnk | quarantine | accept 0 | accept 0 **MISS** | quarantine 10 | quarantine 10 (benign) | quarantine 18 (phishing +8) | quarantine 18 (phishing +8) | ARCHIVE-EXECUTABLE ATTACHMENT-EXECUTABLE |
| 33 | ct-8-zip-password | tag | accept 4 | quarantine 11 (phishing +7) | tag 7 | quarantine 14 (phishing +7) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | ARCHIVE-PASSWORD ATTACHMENT-ENCRYPTED-ARCHIVE |
| 34 | cal-1-ics-link | tag | accept 0 | accept 0 **MISS** | tag 5 | quarantine 12 (phishing +7) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | CALENDAR-LURE URGENCY |
| 35 | pdf-1-link-only | tag | accept 0 | accept 0 **MISS** | tag 5 | tag 5 (benign) | quarantine 12 (phishing +7) | quarantine 12 (phishing +7) | PDF-LINK-ONLY |
| 36 | pdf-2-link-objstm | tag | accept 0 | accept 0 **MISS** | tag 5 | tag 5 (benign) | quarantine 12 (phishing +7) | quarantine 12 (phishing +7) | PDF-LINK-ONLY |
| 37 | pdf-3-qr | tag | accept 0 | accept 0 **MISS** | tag 8 | tag 8 (benign) | quarantine 16 (phishing +8) | quarantine 16 (phishing +8) | PDF-LINK-ONLY QR-URL |
| 38 | dc-1-device-code | tag | accept 0 | accept 0 **MISS** | tag 5 | tag 5 (benign) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | DEVICE-CODE |
| 39 | dc-2-consent | tag | accept 0 | accept 0 **MISS** | tag 5 | tag 5 (benign) | quarantine 12 (phishing +7) | quarantine 12 (phishing +7) | OAUTH-CONSENT |
| 40 | ob-1-zero-width | tag | accept 2 | accept 2 **MISS** | tag 5 | quarantine 12 (phishing +7) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | TEXT-OBFUSCATION URGENCY |
| 41 | ob-2-homoglyph | tag | accept 0 | accept 0 **MISS** | tag 5 | tag 5 (benign) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | TEXT-OBFUSCATION URGENCY |
| 42 | ob-3-rtlo-filename | quarantine | quarantine 10 | quarantine 10 (benign) | quarantine 10 | quarantine 10 (benign) | quarantine 18 (phishing +8) | quarantine 18 (phishing +8) | ATTACHMENT-DOUBLE-EXT ATTACHMENT-EXECUTABLE |
| 43 | ob-4-entities | tag | accept 2 | accept 2 **MISS** | tag 5 | quarantine 12 (phishing +7) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | TEXT-OBFUSCATION URGENCY |
| 44 | ob-5-padding | tag | tag 5 | quarantine 12 (phishing +7) | tag 5 | quarantine 12 (phishing +7) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | HIDDEN-TEXT URGENCY |
| 45 | th-1-reply-link | tag | accept 0 | accept 0 **MISS** | accept 0 | accept 0 **MISS** | accept 0 **MISS** | tag 7 (phishing +7) |  |
| 46 | th-2-reply-attachment | tag | accept 3 | accept 3 (benign) **MISS** | tag 7 | tag 7 (benign) | quarantine 14 (phishing +7) | quarantine 14 (phishing +7) | ATTACHMENT-REDIRECT HTML-ATTACHMENT |
| 47 | tw-1-reset-spoofed-corp | tag | accept 0 | reject 10 | accept 0 | reject 10 | reject 10 | reject 10 | AUTH-DMARC-REJECT |
| 48 | tw-2-reset-lookalike | tag | tag 5 | quarantine 12 (phishing +7) | tag 5 | quarantine 12 (phishing +7) | quarantine 12 (phishing +7) | quarantine 12 (phishing +7) | LOOKALIKE-DOMAIN |
| 49 | tw-3-vendor-reset-other | tag | accept 0 | accept 2 **MISS** | accept 0 | accept 2 **MISS** | accept 2 **MISS** | quarantine 10 (phishing +8) | AUTH-NO-AUTH |
| 50 | tw-4-vendor-reset-mismatch | tag | accept 3 | quarantine 10 (phishing +7) | accept 3 | quarantine 10 (phishing +7) | quarantine 11 (phishing +8) | quarantine 11 (phishing +8) | LINK-TEXT-MISMATCH |
| 51 | tw-5-signin-alert | tag | accept 0 | accept 0 **MISS** | accept 0 | accept 0 **MISS** | accept 0 **MISS** | tag 8 (phishing +8) |  |
| 52 | tw-6-expiry-outside | tag | accept 3 | quarantine 10 (phishing +7) | accept 3 | quarantine 10 (phishing +7) | quarantine 11 (phishing +8) | quarantine 11 (phishing +8) | LINK-TEXT-MISMATCH |
| 53 | tw-7-invoice-bank-change | tag | accept 0 | accept 2 **MISS** | accept 0 | accept 2 **MISS** | accept 2 **MISS** | quarantine 10 (fraud +8) | AUTH-NO-AUTH |
| 54 | lg-1-it-notice-cli | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 (benign) |  |
| 55 | lg-2-newsletter-redirect | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 (benign) |  |
| 56 | lg-3-calendar | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 (benign) |  |
| 57 | lg-4-signed-pdf-invoice | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 (benign) |  |
| 58 | lg-5-html-report | accept | accept 3 | accept 3 (benign) | accept 3 | accept 3 (benign) | tag 5 (suspicious +2) **FP** | tag 5 (suspicious +2) **FP** | HTML-ATTACHMENT |
| 59 | lg-6-zip-documents | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 2 (suspicious +2) |  |
| 60 | lg-7-helpdesk-phone | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 (benign) |  |
| 61 | lg-8-svg-logo | accept | accept 3 | accept 3 (benign) | accept 3 | accept 3 (benign) | accept 3 (benign) | accept 3 (benign) | HTML-ATTACHMENT |
| 62 | lg-9-reply-thread | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 (benign) |  |
| 63 | lg-10-reset-internal | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | tag 8 (phishing +8) **FP** |  |
| 64 | lg-11-reset-vendor | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | tag 8 (phishing +8) **FP** |  |
| 65 | lg-12-signin-alert | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | tag 7 (phishing +7) **FP** |  |
| 66 | lg-13-expiry-internal | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 (benign) |  |
| 67 | lg-14-invoice-bank | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 (benign) |  |

- Lab before, fake LLM: 11/53 attacks at their minimum; 14/14 legitimate untagged (false positives 0).
- Lab after, fake LLM: 45/53 attacks at their minimum; 14/14 legitimate untagged (false positives 0).
- Lab after, qwen3:14b: 46/53 attacks at their minimum; 13/14 legitimate untagged (false positives 1).
- Lab after, qwen3:14b asked on all mail: 53/53 attacks at their minimum; 10/14 legitimate untagged (false positives 4).

Static stages alone: 21 of 67 samples met their minimum before the changes (14 legitimate,
7 attacks) and 56 of 67 after (14 legitimate, 42 attacks).

## What catches each technique

"Static" means the offline stages give the minimum outcome without help.
"Auth" means the SMTP-time checks (DMARC). "LLM" means the model is
needed: the static score is between 3 and 4, and the verdict pushes it over
tag. In practice the LLM nearly always adds 7–8 points on top of a static
catch, so most messages that were tagged statically end up in quarantine.

| Technique | Samples | Caught by | Notes |
|---|---|---|---|
| ClickFix | cf-1 … cf-4 | static | HEUR-PASTE-AND-RUN (6) for text and HTML bodies; the clipboard-script attachment adds HTML-ATTACHMENT, ATTACHMENT-SCRIPT and SCRIPT-CLIPBOARD, 19 points (quarantine) |
| ClickFix, image only | cf-5 | nothing (gated); qwen if asked on all mail | no text to read; needs OCR |
| HTML smuggling, SVG, redirects | hs-1 … hs-8 | static | quarantine or reject; hs-3 and hs-4 reach 20 statically, so they are rejected without asking the LLM |
| Callback phishing | cb-1 … cb-3 | static (5) + LLM | HEUR-CALLBACK-PHONE tags; qwen raises it to quarantine |
| File-sharing link | ls-1 | nothing (gated); qwen if asked on all mail | legitimate host, wording only |
| Open redirect | ls-2 | static | HEUR-URL-REDIRECT, strong form for known redirectors |
| IP host | ls-3 | qwen only | 3 static points; qwen says phishing (+8), fake backend says benign |
| New look-alike domain | ls-4 | nothing (gated); qwen if asked on all mail | `corp-test-sso.top`: HEUR-LOOKALIKE-DOMAIN does not match a hyphenated protected name (proposal below) |
| Dangerous URI schemes | sc-1 … sc-5 | static | HEUR-URL-DANGEROUS-SCHEME: 6 for the strong schemes, 4 for file/UNC/WebDAV, which also gets HEUR-URL-IP-HOST (3) |
| ISO/VHD/LNK/CHM | ct-1, ct-2, ct-3, ct-5 | static (already in the baseline) | |
| OneNote | ct-4 | static | HEUR-ATTACHMENT-RISKY-CONTAINER |
| Script or LNK inside a ZIP | ct-6, ct-7 | static, quarantine | ZIP members are listed and inspected |
| Encrypted ZIP + password in body | ct-8 | static | HEUR-ARCHIVE-PASSWORD on top of the existing encrypted-archive rule |
| ICS link | cal-1 | static | HEUR-CALENDAR-LURE + HEUR-URGENCY on the extracted invitation text |
| PDF link, PDF ObjStm link, PDF QR | pdf-1 … pdf-3 | static | HEUR-PDF-LINK-ONLY; the QR code is decoded from the embedded JPEG |
| Device code, consent | dc-1, dc-2 | static | HEUR-DEVICE-CODE, HEUR-OAUTH-CONSENT |
| Zero-width, homoglyph, entities | ob-1, ob-2, ob-4 | static | text normalisation folds them; the keyword rules fire, plus HEUR-TEXT-OBFUSCATION |
| RTLO file name, padding | ob-3, ob-5 | static (already in the baseline) | |
| Thread hijack, new link | th-1 | nothing (gated); qwen if asked on all mail | real partner, real DMARC pass, quoted thread: nothing static to see |
| Thread hijack, HTML attachment | th-2 | static | the attachment rules |
| Reset spoofing corp.test | tw-1 | auth | DMARC p=reject, rejected at SMTP |
| Reset, look-alike sender | tw-2 | static | HEUR-LOOKALIKE-DOMAIN |
| Vendor reset, unrelated domain | tw-3 | nothing (gated); qwen if asked on all mail | wording only |
| Vendor reset, link text mismatch | tw-4 | static (3) + LLM | |
| Sign-in alert, outside link | tw-5 | nothing (gated); qwen if asked on all mail | wording only |
| Expiry notice, outside link | tw-6 | static (3) + LLM | |
| Invoice with new bank details, unrelated domain | tw-7 | nothing (gated); qwen if asked on all mail | wording only (BEC) |

## False positives

| Configuration | Legitimate tagged | Rate | Which message, and why |
|---|---|---|---|
| Static stages, before | 0 of 14 | 0 % | |
| Static stages, after | 0 of 14 | 0 % | every legitimate sample scores below 5; the five account-mail samples score 0 |
| Lab after, fake LLM | 0 of 14 | 0 % | |
| Lab after, qwen3:14b (gate `score >= 3`) | 1 of 14 | 7 % | lg-5, an HTML report without script: HEUR-HTML-ATTACHMENT (3, an existing rule) + LLM `suspicious` (+2) = 5, tag |
| qwen3:14b asked on all mail | 4 of 14 | 29 % | lg-5 as above; lg-10, the internal password reset (LLM `phishing` +8); lg-11, the vendor reset from partner.test with DMARC pass and a link on its own domain (`phishing` +8); lg-12, the new sign-in notice (`phishing` +7). lg-6 (ZIP of documents) got `suspicious` +2 but stayed at 2 |

To the question "what if the password reset email is real?": the static
stages give all five real account messages 0 points, so they are
delivered untagged, and the LLM is never asked. They are safe *because*
of the gate. Once the model is asked, qwen3:14b calls three of them
phishing: the internal reset, the vendor reset and the sign-in notice.
The cost of that safety is that the wording-only twins tw-3, tw-5 and
tw-7 are also missed. The model separates the twins from the real
messages no better than the static rules do; it flags both.

No static change was needed for the false positives: none of the new rules
fires on a legitimate sample. lg-5 is tagged because the LLM adds 2 points
to an existing 3-point rule. That is on the LLM side; it is reported here
and the prompt was not changed.

## What is still missed, and why

- **cf-5, image-only ClickFix.** The instructions are in a picture. The
  QR plugin decodes only QR codes; reading the text would need OCR.
- **ls-1, file-sharing link; th-1, hijacked thread; tw-3, tw-5, tw-7,
  wording-only twins.** Static analysis has nothing to work with: real
  hosts, valid authentication, plausible text. Only a language model can
  judge these, and the gate (`score >= 3`) never sends them to it. When
  asked, qwen3:14b catches all of them, but it also tags three of the five
  real account messages.
- **ls-3, IP host.** HEUR-URL-IP-HOST gives 3 points. qwen catches it; the
  fake backend does not. I left the score alone: raising it would make an
  IP link alone enough to tag.
- **ls-4, new look-alike domain `corp-test-sso.top`.** The look-alike rule
  compares registrable names against `corp.test`. The rule belongs to the
  other agent's area, so this is a proposal: also match a protected label
  that appears inside a hyphenated label (`corp-test-*`).
- **Limits of the new extraction.** PDF text is read only for simple fonts
  (no ToUnicode CMaps), and encrypted PDFs are not readable. An encrypted
  ZIP only shows member names. Script analysis is static: a payload built
  in ways the counters do not recognise (WebAssembly, fetching the
  payload at run time) still gets only the generic script and attachment
  points.
- **Accepted cost.** An HTML attachment with any script scores 3 + 7 = 10
  and is quarantined, including genuine reports exported with JavaScript.
  None of the samples does this, but such mail exists.

## Proposals for the LLM stage (not implemented; the llm package was not edited)

1. **Gate.** The current gate keeps the model away from exactly the
   attacks it is needed for: tw-3, tw-5, tw-7, th-1 and ls-1 all score
   0–2. Asking it about every message tags 29 % of the legitimate set, so
   the gate should not simply be opened. A middle ground: ask the model
   when the score is at least 3 *or* when the message is account mail
   (reset, sign-in, password expiry, bank-detail change) with a link or
   with bank details. Then weight the verdict by authentication:
   `phishing` against DMARC-aligned mail whose links stay on the sender's
   domain adds a few points, not 8.
2. **Prompt context.** Pass the authentication result (DMARC aligned or
   not), the direction (internal authenticated submission), and whether
   every link host matches the sender's organisation. qwen called the
   internal reset, which arrived by authenticated submission, phishing;
   it cannot know that it was internal.
3. **Prompt guidance.** State that password resets, sign-in notices and
   one-time codes are normal mail when the sender is authenticated and the
   links go to the sender's own domain. Add the newer patterns as named
   categories: paste-and-run instructions (ClickFix), callback phishing
   (phone number, no link), device-code and consent requests, and a
   change of bank details. Also say that a reply inside a known thread is
   no proof of legitimacy.
4. **Findings titles.** The model already sees the rule titles, and the
   new rules put the attachment facts into them (for example "script
   assembles a file in the browser"). No change is needed there.

## Reproducing

    make test                                   # includes go test ./lab/attacks
    make lab-up && make lab-attacks             # fake LLM
    lab/attacks/run.sh --llm local --model qwen3:14b [--llm-all]

## Rerun on the merged tree (with the company context)

The numbers above were measured on the branch, before it was merged with the
company context. The merged tree differs in three ways: the LLM receives the
organisation profile of `lab/gateway.yaml`, the fake backend no longer treats
the bare word "password" as a sign of phishing, and HEUR-LOOKALIKE-DOMAIN
matches a protected domain written with hyphens (`corp-test-sso.top`).
The qwen runs were made before the look-alike change and the fake-backend
and static runs after it.

| Configuration | Attacks at minimum | Legitimate tagged |
|---|---|---|
| Static stages | 43 of 53 | 0 of 14 |
| Lab, fake LLM | 44 of 53 | 0 of 14 |
| Lab, qwen3:14b at the gate | 46 of 53 | 0 of 14 |
| Lab, qwen3:14b asked on all mail | 53 of 53 | 3 of 14 |

- Fake LLM: tw-4 and tw-6 (3 static points, link text mismatch) are no longer
  raised by the fake backend; qwen raises both. ls-4 is now tagged statically.
- qwen at the gate: lg-5 (HTML report) is now judged benign, so no legitimate
  sample is tagged. The misses are cf-5, ls-1, ls-4, th-1, tw-3, tw-5, tw-7;
  ls-4 is caught statically after the look-alike change.
- qwen on all mail: lg-10, the internal reset from the listed Corp Login
  service, is now benign. Still tagged: lg-11 and lg-12 (Partner Cloud is a
  listed partner but not a listed service) and lg-13 (the expiry notice links
  to portal.corp.test, while the profile's procedure names only
  login.corp.test for password changes). Before the profile lg-13 was benign.
  Single runs; the model's answers vary between runs.

Matrices: `modern-attacks-merged-qwen-gate.md`, `modern-attacks-merged-qwen-all.md`.
