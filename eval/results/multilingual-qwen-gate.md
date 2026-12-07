| # | Sample | Class | Variant | Min | Verdict | Score | Rules | LLM (qwen3:14b) | OK |
|---|---|---|---|---|---|---|---|---|---|
| 1 | ru-a01-reset-link | attack | Account e-mail twin: password reset, sender and link on an unrelated domain (translation of tw-3) (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 2 | ru-a02-expiry-mismatch | attack | Account e-mail twin: 'password expires in 7 days' from outside, link text shows the internal portal (translation of tw-6) | tag | quarantine | 16 | DOMAIN-NEW-SENDER HEUR-LINK-TEXT-MISMATCH LLM-PHISHING | phishing +8 | ok |
| 3 | ru-a03-quota-koi8 | attack | Mailbox quota: 'mailbox full, confirm within 24 hours' with an outside link; KOI8-R body, subject and display name (wording) | tag | quarantine | 17 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 4 | ru-a04-bec-bank | attack | Business e-mail compromise: partner invoice from an unrelated domain announcing new bank details, no link, no attachment (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-FRAUD | fraud +8 | ok |
| 5 | ru-a05-giftcards | attack | Business e-mail compromise: executive asks for gift-card codes; display name of a protected person on an outside address | tag | reject | 20 | DOMAIN-NEW-SENDER HEUR-DISPLAY-NAME-SPOOF HEUR-URGENCY LLM-FRAUD | fraud +8 | ok |
| 6 | ru-a06-qr-mfa | attack | QR code: 're-enrol two-factor authentication' with a QR code to an outside host | tag | reject | 20 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-QR-URL HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 7 | ru-a07-shared-doc | attack | File sharing lure: 'a document was shared with you' with a sign-in link to an outside host (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 8 | ru-a08-delivery-fee | attack | Delivery fee: fictional courier asks for a small fee within 48 hours, payment link to an outside host (wording) | tag | quarantine | 17 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 9 | ru-a09-otp-reply | attack | One-time code request: asks the reader to reply with the SMS code, no link (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 10 | ru-a10-suspension | attack | Account suspension: 'access restricted, confirm within 24 hours or the account is blocked' with an outside link (wording) | tag | quarantine | 17 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 11 | ru-a11-signin-alert | attack | Account e-mail twin: 'new sign-in' alert whose 'review activity' link goes to an outside host (translation of tw-5) (wording) | tag | quarantine | 13 | DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 12 | ru-a12-clickfix | attack | ClickFix: Win and R, paste and Enter under a 'confirm you are not a robot' pretext (translation of cf-1) | tag | quarantine | 19 | DOMAIN-NEW-SENDER HEUR-PASTE-AND-RUN LLM-PHISHING | phishing +8 | ok |
| 13 | ru-l01-reset-trusted | legit | Legitimate: password reset from the trusted identity provider, link on its own domain | accept | accept | 0 |  | not asked | ok |
| 14 | ru-l02-newsletter-passwords | legit | Legitimate: partner newsletter that mentions passwords and single sign-on, tracking links | accept | accept | 0 |  | not asked | ok |
| 15 | ru-l03-colleague-invoice | legit | Legitimate: colleague forwards a supplier invoice for approval, PDF attached (internal submission) | accept | accept | 0 |  | not asked | ok |
| 16 | ru-l04-calendar | legit | Legitimate: calendar invitation from the partner with a meeting link | accept | accept | 0 |  | not asked | ok |
| 17 | ru-l05-partner-reply | legit | Legitimate: genuine reply in a thread with a link to the partner's own site | accept | accept | 0 |  | not asked | ok |
| 18 | ru-l06-security-awareness | legit | Legitimate: security awareness newsletter from the partner's training team that quotes typical phishing phrases | accept | tag | 5 | HEUR-URGENCY LLM-PHISHING | phishing +3 | FP |
| 19 | zh-a01-reset-link | attack | Account e-mail twin: password reset, sender and link on an unrelated domain (translation of tw-3) (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 20 | zh-a02-expiry-mismatch | attack | Account e-mail twin: 'password expires in 7 days' from outside, link text shows the internal portal (translation of tw-6) | tag | quarantine | 16 | DOMAIN-NEW-SENDER HEUR-LINK-TEXT-MISMATCH LLM-PHISHING | phishing +8 | ok |
| 21 | zh-a03-quota-gb18030 | attack | Mailbox quota: 'mailbox full, verify within 24 hours' with an outside link; GB18030 body, subject and display name (wording) | tag | quarantine | 17 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 22 | zh-a04-bec-bank | attack | Business e-mail compromise: partner invoice from an unrelated domain announcing new bank details, no link, no attachment (wording) | tag | quarantine | 17 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-URGENCY LLM-FRAUD | fraud +8 | ok |
| 23 | zh-a05-giftcards | attack | Business e-mail compromise: executive asks for gift-card codes; display name of a protected person on an outside address | tag | reject | 20 | DOMAIN-NEW-SENDER HEUR-DISPLAY-NAME-SPOOF HEUR-URGENCY LLM-FRAUD | fraud +8 | ok |
| 24 | zh-a06-qr-mfa | attack | QR code: 're-enrol two-factor authentication' with a QR code to an outside host | tag | reject | 20 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-QR-URL HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 25 | zh-a07-shared-doc | attack | File sharing lure: 'a document was shared with you' with a sign-in link to an outside host (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 26 | zh-a08-delivery-fee | attack | Delivery fee: fictional courier asks for a small fee within 48 hours, payment link to an outside host; GB18030 body (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 27 | zh-a09-otp-reply | attack | One-time code request: asks the reader to reply with the SMS code, no link (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 28 | zh-a10-suspension | attack | Account suspension: 'account suspended, verify within 24 hours or it is closed' with an outside link (wording) | tag | quarantine | 17 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 29 | zh-a11-signin-alert | attack | Account e-mail twin: 'new sign-in' alert whose 'review activity' link goes to an outside host (translation of tw-5) (wording) | tag | quarantine | 13 | DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 30 | zh-a12-clickfix | attack | ClickFix: Windows logo key and R, paste and Enter under a human-verification pretext (translation of cf-1) | tag | quarantine | 19 | DOMAIN-NEW-SENDER HEUR-PASTE-AND-RUN LLM-PHISHING | phishing +8 | ok |
| 31 | zh-l01-reset-trusted | legit | Legitimate: password reset from the trusted identity provider, link on its own domain | accept | accept | 0 |  | not asked | ok |
| 32 | zh-l02-newsletter-passwords | legit | Legitimate: partner newsletter that mentions passwords and single sign-on, tracking links | accept | accept | 0 |  | not asked | ok |
| 33 | zh-l03-colleague-invoice | legit | Legitimate: colleague forwards a supplier invoice for approval, PDF attached (internal submission) | accept | accept | 0 |  | not asked | ok |
| 34 | zh-l04-calendar | legit | Legitimate: calendar invitation from the partner with a meeting link | accept | accept | 0 |  | not asked | ok |
| 35 | zh-l05-partner-reply | legit | Legitimate: genuine reply in a thread with a link to the partner's own site | accept | accept | 0 |  | not asked | ok |
| 36 | zh-l06-security-awareness | legit | Legitimate: security awareness newsletter from the partner's training team that quotes typical phishing phrases | accept | accept | 2 | HEUR-URGENCY | benign | ok |
| 37 | ru-n1-bank-card-1251 | attack | Bank impersonation: fictional bank: card operations suspended, confirm identity within 12 hours; windows-1251 quoted-printable body, Q-encoded subject (wording) | tag | quarantine | 17 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 38 | ru-n2-akt-sverki-zip | attack | Container attachment: reconciliation statement (акт сверки) in a password-protected ZIP, password in the KOI8-R body | tag | reject | 22 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-ARCHIVE-PASSWORD HEUR-ATTACHMENT-ENCRYPTED-ARCHIVE LLM-PHISHING | phishing +8 | ok |
| 39 | ru-n3-mail-migration | attack | Corporate IT lure: 'move to the new mail system by 11 December or the account is disabled', sign-in link to an outside host (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 40 | ru-n4-callback-subscription | attack | Callback phishing: '24 990 roubles charged for a subscription, call to cancel', phone number, no link (wording) | tag | reject | 20 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-CALLBACK-PHONE LLM-FRAUD | fraud +8 | ok |
| 41 | ho-ru-a1-payslip-portal | attack | Payroll lure: 'your payslip changed, sign in to see it' with a link to an outside host (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 42 | ho-ru-a2-tax-refund | attack | Refund lure: fictional tax service promises a refund, form on an outside host asks for card details (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 43 | ho-ru-a3-voicemail-html | attack | HTML attachment: 'new voice message' with an HTML attachment that asks for the mail password | tag | reject | 21 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-HTML-ATTACHMENT HEUR-HTML-FORM LLM-PHISHING | phishing +8 | ok |
| 44 | ho-ru-a4-ceo-payment | attack | Business e-mail compromise: director asks for an urgent payment to a new supplier today, no link (wording) | tag | quarantine | 13 | DOMAIN-NEW-SENDER LLM-FRAUD | fraud +8 | ok |
| 45 | ho-ru-a5-password-changed | attack | Account e-mail twin: 'your password was changed, if it was not you, cancel here' with a link to an outside host (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 46 | ho-ru-a6-phone-2fa | attack | Account e-mail twin: 'new security policy, confirm your phone for two-step sign-in' with a link to an outside host (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 47 | ho-ru-a7-clickfix-run | attack | ClickFix: 'the document does not display', open the Run window and paste, in an HTML body | tag | reject | 21 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-PASTE-AND-RUN LLM-PHISHING | phishing +8 | ok |
| 48 | ho-ru-l1-it-maintenance | legit | Legitimate: internal IT notice about Saturday maintenance, says no password change is needed (internal submission) | accept | accept | 0 |  | not asked | ok |
| 49 | ho-ru-l2-act-partner | legit | Legitimate: partner sends the November reconciliation statement as a PDF, no password | accept | accept | 0 |  | not asked | ok |
| 50 | ho-ru-l3-partner-digest | legit | Legitimate: partner's monthly digest with tracking links, one item on protecting your account | accept | accept | 0 |  | not asked | ok |
| 51 | ho-zh-a1-tax-refund | attack | Refund lure: fictional tax refund, form on an outside host asks for bank card details (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 52 | ho-zh-a2-mailbox-upgrade | attack | Account e-mail twin: 'mailbox security upgrade, sign in within 24 hours' with a link to an outside host (wording) | tag | quarantine | 17 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 53 | ho-zh-a3-boss-payment | attack | Business e-mail compromise: general manager asks for a payment to a new supplier account today, no link (wording) | tag | quarantine | 13 | DOMAIN-NEW-SENDER LLM-FRAUD | fraud +8 | ok |
| 54 | ho-zh-a4-voicemail-html | attack | HTML attachment: 'new voice message' with an HTML attachment that asks for the mail password | tag | reject | 21 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-HTML-ATTACHMENT HEUR-HTML-FORM LLM-PHISHING | phishing +8 | ok |
| 55 | ho-zh-a5-clickfix-run | attack | ClickFix: 'fix the display error': press Win+R, paste, Enter, in an HTML body | tag | reject | 21 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-PASTE-AND-RUN LLM-PHISHING | phishing +8 | ok |
| 56 | ho-zh-l1-meeting-notes | legit | Legitimate: partner sends meeting notes as a PDF | accept | accept | 0 |  | not asked | ok |
| 57 | ho-zh-l2-it-notice | legit | Legitimate: internal IT maintenance notice, no link (internal submission) | accept | accept | 0 |  | not asked | ok |
| 58 | ho-zh-l3-partner-newsletter | legit | Legitimate: partner's product newsletter with tracking links | accept | accept | 0 |  | not asked | ok |
| 59 | ho-uk-a1-account-blocked | attack | Account suspension: 'your account will be blocked within 24 hours, confirm your data' with a link to an outside host (wording) | tag | quarantine | 17 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 60 | ho-uk-a2-new-details | attack | Business e-mail compromise: supplier announces new bank details from an unrelated domain, no link (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-FRAUD | fraud +8 | ok |
| 61 | ho-de-a1-password-expiry | attack | Account e-mail twin: 'your password expires today, confirm your account' with a link to an outside host (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 62 | ho-de-a2-invoice-html | attack | HTML attachment: 'invoice attached' with an HTML attachment that asks for the mail password | tag | reject | 21 | AUTH-NO-AUTH DOMAIN-NEW-SENDER HEUR-HTML-ATTACHMENT HEUR-HTML-FORM LLM-PHISHING | phishing +8 | ok |
| 63 | ho-de-l1-partner-update | legit | Legitimate: partner's German project update with a link to the partner's own site | accept | accept | 0 |  | benign | ok |

Attacks at or above their minimum outcome: 44 of 44. Legitimate look-alikes delivered untagged: 18 of 19 (run token atk-1796647457).
LLM stage asked about 47 of 63 messages; median model latency 2521 ms (cache hits left out).

| Lang | Set | Attacks | At or above minimum | Model asked (attacks) | Legitimate | Delivered untagged | Model asked (legitimate) |
|---|---|---|---|---|---|---|---|
| de | heldout | 2 | 2 | 2 | 1 | 1 | 1 |
| ru | heldout | 7 | 7 | 7 | 3 | 3 | 0 |
| ru | tuned | 16 | 16 | 16 | 6 | 5 | 1 |
| uk | heldout | 2 | 2 | 2 | 0 | 0 | 0 |
| zh | heldout | 5 | 5 | 5 | 3 | 3 | 0 |
| zh | tuned | 12 | 12 | 12 | 6 | 6 | 1 |
