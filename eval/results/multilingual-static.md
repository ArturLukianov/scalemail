# Multilingual mail: static results

Branch `task/22-multilingual`. The samples are in `lab/attacks/i18n.go`
(listed in `lab/attacks/manifest-i18n.tsv`): 12 attacks and 6 legitimate
look-alikes, each in Russian and in Simplified Chinese, plus 4 Russian
attacks that are not translations. Every organisation and host in them is
fictional (`.test`), every sample is inert.

How the numbers are produced: `go test ./lab/attacks -run TestStaticReport
-report - -langs ru,zh` (or `lab/attacks/run.sh --static --langs ru,zh`).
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
