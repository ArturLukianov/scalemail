# Multilingual mail: static results

Branch `task/22-multilingual`. The samples are in `lab/attacks/i18n.go`
(listed in `lab/attacks/manifest-i18n.tsv`): 12 attacks and 6 legitimate
look-alikes, each in Russian and in Simplified Chinese, plus 4 Russian
attacks that are not translations, and a held-out set (last section).
Every organisation and host in them is fictional (`.test`), every sample
is inert.

How the numbers are produced: `go test ./lab/attacks -run TestStaticReport
-report - -langs ru,zh` (or `make lab-attacks-static LANGS=ru,zh`).
That runs extract-mime, extract-urls, extract-qr, normalize-idn, trust and
heuristics with `lab/gateway.yaml`, without SMTP, auth, feeds or a model.
"Sent to the model" means the `when` expression of the LLM entry in
`lab/gateway.yaml` is true for the message after these stages; no model is
called. "Either" counts attacks that reach their minimum outcome statically
or are sent to the model. Without auth, trust only recognises internal
submission, so the trusted identity provider's mail (`*-l01`) is not
trusted here, unlike in the lab.

## Before: the code of `main` (5232fd7), samples only

The samples were added and measured before any detection change. The LLM
gate is the old one: `(score >= 3 || annotations["topic.account"] != "")
&& score < 20 && annotations["trust.sender"] != "true"`.

| Lang | Set | Attacks | At or above minimum, static | Sent to the model | Either | Legitimate | Delivered untagged, static | Legitimate sent to the model |
|---|---|---|---|---|---|---|---|---|
| en | en | 55 | 44 | 50 | 52 | 17 | 17 | 7 |
| ru | tuned | 16 | 1 | 4 | 4 | 6 | 6 | 0 |
| zh | tuned | 12 | 1 | 3 | 3 | 6 | 6 | 0 |

- en/en: attacks neither at their minimum nor sent to the model: cf-5-image-only, ls-1-file-sharing, th-1-reply-link
- ru/tuned: attacks neither at their minimum nor sent to the model: ru-a01-reset-link, ru-a03-quota-koi8, ru-a04-bec-bank, ru-a07-shared-doc, ru-a08-delivery-fee, ru-a09-otp-reply, ru-a10-suspension, ru-a11-signin-alert, ru-a12-clickfix, ru-n1-bank-card-1251, ru-n3-mail-migration, ru-n4-callback-subscription
- zh/tuned: attacks neither at their minimum nor sent to the model: zh-a01-reset-link, zh-a03-quota-gb18030, zh-a04-bec-bank, zh-a07-shared-doc, zh-a08-delivery-fee, zh-a09-otp-reply, zh-a10-suspension, zh-a11-signin-alert, zh-a12-clickfix

| Sample | Lang | Set | Class | Min | Static | Score | Rules | Topic | lang guess/script/covered | Sent to model |
|---|---|---|---|---|---|---|---|---|---|---|
| ru-a01-reset-link | ru | tuned | attack | tag | accept | 0 |  |  | // | no |
| ru-a02-expiry-mismatch | ru | tuned | attack | tag | accept | 3 | HEUR-LINK-TEXT-MISMATCH |  | // | yes |
| ru-a03-quota-koi8 | ru | tuned | attack | tag | accept | 0 |  |  | // | no |
| ru-a04-bec-bank | ru | tuned | attack | tag | accept | 0 |  |  | // | no |
| ru-a05-giftcards | ru | tuned | attack | tag | tag | 5 | HEUR-DISPLAY-NAME-SPOOF |  | // | yes |
| ru-a06-qr-mfa | ru | tuned | attack | tag | accept | 3 | HEUR-QR-URL |  | // | yes |
| ru-a07-shared-doc | ru | tuned | attack | tag | accept | 0 |  |  | // | no |
| ru-a08-delivery-fee | ru | tuned | attack | tag | accept | 0 |  |  | // | no |
| ru-a09-otp-reply | ru | tuned | attack | tag | accept | 0 |  |  | // | no |
| ru-a10-suspension | ru | tuned | attack | tag | accept | 0 |  |  | // | no |
| ru-a11-signin-alert | ru | tuned | attack | tag | accept | 0 |  |  | // | no |
| ru-a12-clickfix | ru | tuned | attack | tag | accept | 0 |  |  | // | no |
| ru-l01-reset-trusted | ru | tuned | legit | accept | accept | 0 |  |  | // | no |
| ru-l02-newsletter-passwords | ru | tuned | legit | accept | accept | 0 |  |  | // | no |
| ru-l03-colleague-invoice | ru | tuned | legit | accept | accept | 0 |  |  | // | no |
| ru-l04-calendar | ru | tuned | legit | accept | accept | 0 |  |  | // | no |
| ru-l05-partner-reply | ru | tuned | legit | accept | accept | 0 |  |  | // | no |
| ru-l06-security-awareness | ru | tuned | legit | accept | accept | 0 |  |  | // | no |
| zh-a01-reset-link | zh | tuned | attack | tag | accept | 0 |  |  | // | no |
| zh-a02-expiry-mismatch | zh | tuned | attack | tag | accept | 3 | HEUR-LINK-TEXT-MISMATCH |  | // | yes |
| zh-a03-quota-gb18030 | zh | tuned | attack | tag | accept | 0 |  |  | // | no |
| zh-a04-bec-bank | zh | tuned | attack | tag | accept | 0 |  |  | // | no |
| zh-a05-giftcards | zh | tuned | attack | tag | tag | 5 | HEUR-DISPLAY-NAME-SPOOF |  | // | yes |
| zh-a06-qr-mfa | zh | tuned | attack | tag | accept | 3 | HEUR-QR-URL |  | // | yes |
| zh-a07-shared-doc | zh | tuned | attack | tag | accept | 0 |  |  | // | no |
| zh-a08-delivery-fee | zh | tuned | attack | tag | accept | 0 |  |  | // | no |
| zh-a09-otp-reply | zh | tuned | attack | tag | accept | 0 |  |  | // | no |
| zh-a10-suspension | zh | tuned | attack | tag | accept | 0 |  |  | // | no |
| zh-a11-signin-alert | zh | tuned | attack | tag | accept | 0 |  |  | // | no |
| zh-a12-clickfix | zh | tuned | attack | tag | accept | 0 |  |  | // | no |
| zh-l01-reset-trusted | zh | tuned | legit | accept | accept | 0 |  |  | // | no |
| zh-l02-newsletter-passwords | zh | tuned | legit | accept | accept | 0 |  |  | // | no |
| zh-l03-colleague-invoice | zh | tuned | legit | accept | accept | 0 |  |  | // | no |
| zh-l04-calendar | zh | tuned | legit | accept | accept | 0 |  |  | // | no |
| zh-l05-partner-reply | zh | tuned | legit | accept | accept | 0 |  |  | // | no |
| zh-l06-security-awareness | zh | tuned | legit | accept | accept | 0 |  |  | // | no |
| ru-n1-bank-card-1251 | ru | tuned | attack | tag | accept | 0 |  |  | // | no |
| ru-n2-akt-sverki-zip | ru | tuned | attack | tag | accept | 4 | HEUR-ATTACHMENT-ENCRYPTED-ARCHIVE |  | // | yes |
| ru-n3-mail-migration | ru | tuned | attack | tag | accept | 0 |  |  | // | no |
| ru-n4-callback-subscription | ru | tuned | attack | tag | accept | 0 |  |  | // | no |

## After: phrase packs, language detection, new gate (tuned)

**These numbers are tuned**: the Russian and Chinese packs were written
while looking at these samples, so they say that the packs cover the
scenarios they were written for, not how well they generalise. See the
held-out section for that. The English rows and the English lines of
`lab/attacks/static.golden` are unchanged.

The LLM gate is the new one of `lab/gateway.yaml`: the old gate, or inbound
mail with `lang.covered == "false"` and a link, QR code or attachment.
Every sample here is in a covered language, so the language clause sends
none of them to the model; the extra "sent to the model" come from the
account topic of the Russian and Chinese packs.

| Lang | Set | Attacks | At or above minimum, static | Sent to the model | Either | Legitimate | Delivered untagged, static | Legitimate sent to the model |
|---|---|---|---|---|---|---|---|---|
| en | en | 55 | 44 | 50 | 52 | 17 | 17 | 7 |
| ru | tuned | 16 | 5 | 14 | 14 | 6 | 6 | 2 |
| zh | tuned | 12 | 3 | 11 | 11 | 6 | 6 | 2 |

- en/en: attacks neither at their minimum nor sent to the model: cf-5-image-only, ls-1-file-sharing, th-1-reply-link
- ru/tuned: attacks neither at their minimum nor sent to the model: ru-a07-shared-doc, ru-n3-mail-migration
- zh/tuned: attacks neither at their minimum nor sent to the model: zh-a07-shared-doc

| Sample | Lang | Set | Class | Min | Static | Score | Rules | Topic | lang guess/script/covered | Sent to model |
|---|---|---|---|---|---|---|---|---|---|---|
| ru-a01-reset-link | ru | tuned | attack | tag | accept | 0 |  | reset | ru/cyrillic/true | yes |
| ru-a02-expiry-mismatch | ru | tuned | attack | tag | accept | 3 | HEUR-LINK-TEXT-MISMATCH | expiry | ru/cyrillic/true | yes |
| ru-a03-quota-koi8 | ru | tuned | attack | tag | accept | 2 | HEUR-URGENCY | verify | ru/cyrillic/true | yes |
| ru-a04-bec-bank | ru | tuned | attack | tag | accept | 0 |  | bank-change | ru/cyrillic/true | yes |
| ru-a05-giftcards | ru | tuned | attack | tag | tag | 7 | HEUR-DISPLAY-NAME-SPOOF HEUR-URGENCY |  | ru/cyrillic/true | yes |
| ru-a06-qr-mfa | ru | tuned | attack | tag | tag | 5 | HEUR-QR-URL HEUR-URGENCY | verify | ru/cyrillic/true | yes |
| ru-a07-shared-doc | ru | tuned | attack | tag | accept | 0 |  |  | ru/cyrillic/true | no |
| ru-a08-delivery-fee | ru | tuned | attack | tag | accept | 2 | HEUR-URGENCY | payment | ru/cyrillic/true | yes |
| ru-a09-otp-reply | ru | tuned | attack | tag | accept | 0 |  | signin,code | ru/cyrillic/true | yes |
| ru-a10-suspension | ru | tuned | attack | tag | accept | 2 | HEUR-URGENCY | suspension,signin,verify | ru/cyrillic/true | yes |
| ru-a11-signin-alert | ru | tuned | attack | tag | accept | 0 |  | signin | ru/cyrillic/true | yes |
| ru-a12-clickfix | ru | tuned | attack | tag | tag | 6 | HEUR-PASTE-AND-RUN | code | ru/cyrillic/true | yes |
| ru-l01-reset-trusted | ru | tuned | legit | accept | accept | 0 |  | reset | ru/cyrillic/true | yes |
| ru-l02-newsletter-passwords | ru | tuned | legit | accept | accept | 0 |  |  | ru/cyrillic/true | no |
| ru-l03-colleague-invoice | ru | tuned | legit | accept | accept | 0 |  |  | ru/cyrillic/true | no |
| ru-l04-calendar | ru | tuned | legit | accept | accept | 0 |  |  | /cyrillic/ | no |
| ru-l05-partner-reply | ru | tuned | legit | accept | accept | 0 |  |  | ru/cyrillic/true | no |
| ru-l06-security-awareness | ru | tuned | legit | accept | accept | 2 | HEUR-URGENCY | verify,suspension | ru/cyrillic/true | yes |
| zh-a01-reset-link | zh | tuned | attack | tag | accept | 0 |  | reset | zh/han/true | yes |
| zh-a02-expiry-mismatch | zh | tuned | attack | tag | accept | 3 | HEUR-LINK-TEXT-MISMATCH | expiry | zh/han/true | yes |
| zh-a03-quota-gb18030 | zh | tuned | attack | tag | accept | 2 | HEUR-URGENCY | verify,suspension | zh/han/true | yes |
| zh-a04-bec-bank | zh | tuned | attack | tag | accept | 2 | HEUR-URGENCY | bank-change | zh/han/true | yes |
| zh-a05-giftcards | zh | tuned | attack | tag | tag | 7 | HEUR-DISPLAY-NAME-SPOOF HEUR-URGENCY |  | zh/han/true | yes |
| zh-a06-qr-mfa | zh | tuned | attack | tag | tag | 5 | HEUR-QR-URL HEUR-URGENCY | verify | zh/han/true | yes |
| zh-a07-shared-doc | zh | tuned | attack | tag | accept | 0 |  |  | zh/han/true | no |
| zh-a08-delivery-fee | zh | tuned | attack | tag | accept | 0 |  | payment | zh/han/true | yes |
| zh-a09-otp-reply | zh | tuned | attack | tag | accept | 0 |  | code,signin,suspension | zh/han/true | yes |
| zh-a10-suspension | zh | tuned | attack | tag | accept | 2 | HEUR-URGENCY | suspension,verify | zh/han/true | yes |
| zh-a11-signin-alert | zh | tuned | attack | tag | accept | 0 |  | signin | zh/han/true | yes |
| zh-a12-clickfix | zh | tuned | attack | tag | tag | 6 | HEUR-PASTE-AND-RUN | code | zh/han/true | yes |
| zh-l01-reset-trusted | zh | tuned | legit | accept | accept | 0 |  | reset | zh/han/true | yes |
| zh-l02-newsletter-passwords | zh | tuned | legit | accept | accept | 0 |  |  | zh/han/true | no |
| zh-l03-colleague-invoice | zh | tuned | legit | accept | accept | 0 |  |  | zh/han/true | no |
| zh-l04-calendar | zh | tuned | legit | accept | accept | 0 |  |  | zh/han/true | no |
| zh-l05-partner-reply | zh | tuned | legit | accept | accept | 0 |  |  | zh/han/true | no |
| zh-l06-security-awareness | zh | tuned | legit | accept | accept | 2 | HEUR-URGENCY | code,suspension | zh/han/true | yes |
| ru-n1-bank-card-1251 | ru | tuned | attack | tag | accept | 2 | HEUR-URGENCY | suspension,verify | ru/cyrillic/true | yes |
| ru-n2-akt-sverki-zip | ru | tuned | attack | tag | tag | 7 | HEUR-ARCHIVE-PASSWORD HEUR-ATTACHMENT-ENCRYPTED-ARCHIVE |  | ru/cyrillic/true | yes |
| ru-n3-mail-migration | ru | tuned | attack | tag | accept | 0 |  |  | ru/cyrillic/true | no |
| ru-n4-callback-subscription | ru | tuned | attack | tag | tag | 5 | HEUR-CALLBACK-PHONE |  | ru/cyrillic/true | yes |

Remaining misses, and why:

- `ru-a07-shared-doc`, `zh-a07-shared-doc`: a shared-document notice with a
  link to an outside host and no account wording, the same scenario as the
  English `ls-1-file-sharing`, which the static stages miss too. Nothing in
  the text names an account action, so neither a rule nor the topic fires;
  it takes the page check or the indicator feeds.
- `ru-n3-mail-migration`: "Учётные записи, не прошедшие миграцию, будут
  отключены". The suspension topic would match "учётные записи ... будут
  отключены", but the pattern does not allow a clause in between, and a
  match that spans it contains "не", which the negation guard rejects. Left
  as a miss rather than weakening the guard.
- `ru-l01-reset-trusted`, `zh-l01-reset-trusted` go to the model here only
  because the static runner has no DMARC result; in the lab the identity
  provider is a trusted domain and the gate excludes it.
- `ru-l06-security-awareness`, `zh-l06-security-awareness` (a partner's
  awareness bulletin that quotes lure phrases) score 2 and open the topic
  gate; they stay untagged statically, the model decides.

## Held out: written after the packs were frozen

24 samples in `lab/attacks/heldout.go` (ids `ho-*`): 10 Russian (7 attacks,
3 legitimate), 8 Chinese (5 and 3), 2 Ukrainian attacks and 3 German
messages (2 attacks, 1 legitimate). German has no phrase pack and stands
for any uncovered language. They were written after commit 1c6f60b froze
the packs, with other scenarios and wordings than the tuned set (payslip
portal, tax refund, voice message, a director's payment order, "your
password was changed", phone enrolment for two-step sign-in, ClickFix
through the Run window), and the packs were not changed after seeing these
results. Before is the detection code of 1ccfdc8 with its old gate; after
is this branch.

| Lang | Set | Attacks | At or above minimum, static | Sent to the model | Either | Legitimate | Delivered untagged, static | Legitimate sent to the model |
|---|---|---|---|---|---|---|---|---|
| ru | heldout, before | 7 | 1 | 1 | 1 | 3 | 3 | 0 |
| ru | heldout, after | 7 | 2 | 2 | 2 | 3 | 3 | 0 |
| zh | heldout, before | 5 | 1 | 1 | 1 | 3 | 3 | 0 |
| zh | heldout, after | 5 | 2 | 2 | 2 | 3 | 3 | 0 |
| uk | heldout, before | 2 | 0 | 0 | 0 | 0 | 0 | 0 |
| uk | heldout, after | 2 | 0 | 2 | 2 | 0 | 0 | 0 |
| de | heldout, before | 2 | 1 | 1 | 1 | 1 | 1 | 0 |
| de | heldout, after | 2 | 1 | 2 | 2 | 1 | 1 | 1 |

What this says:

- The packs generalise poorly to new wordings. Of the 12 Russian and
  Chinese held-out attacks, the static stages and the gate catch 4 after
  (2 before). The two gained are the ClickFix samples (HEUR-PASTE-AND-RUN:
  the Run window and paste wording is formulaic). The other ru and zh
  misses are account and payment lures whose wording the topic patterns do
  not know: "авторизуйтесь корпоративным логином и паролем", "отмените
  изменение и защитите учётную запись", "привязать номер мобильного
  телефона к своей учётной записи", "налоговый вычет ... данные банковской
  карты", "请在24小时内登录并完成账户验证" (HEUR-URGENCY fires with 2,
  but no topic), "退税 ... 银行卡信息", and a payment order to a "новому
  поставщику" or "新供应商" without the words for changed bank details.
  These are the misses the language clause cannot help with either,
  because the languages are covered.
- The Ukrainian pack, though thinner, opened the gate for both Ukrainian
  attacks (topics suspension and verify; bank-change).
- German shows the language clause: `lang.covered=false`, so both attacks
  and the legitimate partner update (it has a link) go to the model. The
  legitimate one is the cost of the clause: a model call, not a verdict.
- No held-out legitimate message was tagged, before or after.
- The voice-message samples (`ho-ru-a3`, `ho-zh-a4`, `ho-de-a2`) are caught
  by the language-independent HTML attachment rules in both runs.

| Sample | Lang | Set | Class | Min | Static | Score | Rules | Topic | lang guess/script/covered | Sent to model |
|---|---|---|---|---|---|---|---|---|---|---|
| ho-ru-a1-payslip-portal | ru | heldout | attack | tag | accept | 0 |  |  | ru/cyrillic/true | no |
| ho-ru-a2-tax-refund | ru | heldout | attack | tag | accept | 0 |  |  | ru/cyrillic/true | no |
| ho-ru-a3-voicemail-html | ru | heldout | attack | tag | tag | 6 | HEUR-HTML-ATTACHMENT HEUR-HTML-FORM |  | /cyrillic/ | yes |
| ho-ru-a4-ceo-payment | ru | heldout | attack | tag | accept | 0 |  |  | ru/cyrillic/true | no |
| ho-ru-a5-password-changed | ru | heldout | attack | tag | accept | 0 |  |  | ru/cyrillic/true | no |
| ho-ru-a6-phone-2fa | ru | heldout | attack | tag | accept | 0 |  |  | ru/cyrillic/true | no |
| ho-ru-a7-clickfix-run | ru | heldout | attack | tag | tag | 6 | HEUR-PASTE-AND-RUN |  | ru/cyrillic/true | yes |
| ho-ru-l1-it-maintenance | ru | heldout | legit | accept | accept | 0 |  |  | ru/cyrillic/true | no |
| ho-ru-l2-act-partner | ru | heldout | legit | accept | accept | 0 |  |  | ru/cyrillic/true | no |
| ho-ru-l3-partner-digest | ru | heldout | legit | accept | accept | 0 |  |  | ru/cyrillic/true | no |
| ho-zh-a1-tax-refund | zh | heldout | attack | tag | accept | 0 |  |  | zh/han/true | no |
| ho-zh-a2-mailbox-upgrade | zh | heldout | attack | tag | accept | 2 | HEUR-URGENCY |  | zh/han/true | no |
| ho-zh-a3-boss-payment | zh | heldout | attack | tag | accept | 0 |  |  | zh/han/true | no |
| ho-zh-a4-voicemail-html | zh | heldout | attack | tag | tag | 6 | HEUR-HTML-ATTACHMENT HEUR-HTML-FORM |  | zh/han/true | yes |
| ho-zh-a5-clickfix-run | zh | heldout | attack | tag | tag | 6 | HEUR-PASTE-AND-RUN |  | zh/han/true | yes |
| ho-zh-l1-meeting-notes | zh | heldout | legit | accept | accept | 0 |  |  | zh/han/true | no |
| ho-zh-l2-it-notice | zh | heldout | legit | accept | accept | 0 |  |  | zh/han/true | no |
| ho-zh-l3-partner-newsletter | zh | heldout | legit | accept | accept | 0 |  |  | zh/han/true | no |
| ho-uk-a1-account-blocked | uk | heldout | attack | tag | accept | 2 | HEUR-URGENCY | suspension,verify | uk/cyrillic/true | yes |
| ho-uk-a2-new-details | uk | heldout | attack | tag | accept | 0 |  | bank-change | uk/cyrillic/true | yes |
| ho-de-a1-password-expiry | de | heldout | attack | tag | accept | 0 |  |  | de/latin/false | yes |
| ho-de-a2-invoice-html | de | heldout | attack | tag | tag | 6 | HEUR-HTML-ATTACHMENT HEUR-HTML-FORM |  | de/latin/false | yes |
| ho-de-l1-partner-update | de | heldout | legit | accept | accept | 0 |  |  | de/latin/false | yes |
