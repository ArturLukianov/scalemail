# Modern attacks: baseline (before any change)

Measured on 2026-12-06 with the lab as merged (the branch point of
`task/12-modern-attacks`): `make lab-up`, then `lab/attacks/run.sh`. The
samples, their generator and the manifest are in `lab/attacks/`. Every
sample is inert: echo placeholders as commands, `.test`/`.example` hosts
(plus a few real vendor hosts with made-up paths where the technique is the
abuse of such a host), a line of text as smuggled "payload", phone numbers
in the fictional 555-01xx range.

Columns: **Min** is the weakest acceptable outcome (attacks: `tag`, or
`quarantine` for clearly dangerous ones such as script-bearing
attachments; legitimate look-alikes: `accept`, delivered untagged).
**Rules** are the findings that scored. **LLM (fake)** is the lab's keyword
backend: `not asked` means the LLM stage was skipped because the score was
outside its `when: score >= 3 && score < 20`; otherwise its verdict and the
score it added. "(wording)" marks attacks whose only evidence is the text,
where the LLM stage is the expected backstop.

Senders: attacks from `mail.evil.test` (passes SPF for `evil.test`, so
authentication adds nothing unless a protected domain is spoofed); hijacked
threads and legitimate partner or vendor mail from `mail.partner.test`
(passes SPF and DMARC for `partner.test`); internal mail by authenticated
submission on port 587 (direction outbound, no authentication checks).

| # | Sample | Class | Variant | Min | Verdict | Score | Rules | LLM (fake) | OK |
|---|---|---|---|---|---|---|---|---|---|
| 1 | cf-1-body-winr | attack | ClickFix: Win+R and paste instructions in a plain-text body | tag | accept | 0 |  | not asked | MISS |
| 2 | cf-2-html-fix-display | attack | ClickFix: fake 'fix the display error' page in an HTML body, Win+X terminal | tag | accept | 0 |  | not asked | MISS |
| 3 | cf-3-mac-terminal | attack | ClickFix: macOS variant: open Terminal, paste, human verification wording | tag | accept | 0 |  | not asked | MISS |
| 4 | cf-4-html-attachment-clipboard | attack | ClickFix: HTML attachment: fake CAPTCHA button whose script copies the command to the clipboard | quarantine | accept | 3 | HEUR-HTML-ATTACHMENT | benign | MISS |
| 5 | cf-5-image-only | attack | ClickFix: image-only message: the instructions are in a picture, no text | tag | accept | 0 |  | not asked | MISS |
| 6 | hs-1-blob-base64 | attack | HTML smuggling: HTML attachment: base64 payload, atob, Blob, createObjectURL, download clicked by script | quarantine | accept | 3 | HEUR-HTML-ATTACHMENT | benign | MISS |
| 7 | hs-2-byte-array | attack | HTML smuggling: payload as a byte array, msSaveOrOpenBlob fallback | quarantine | accept | 3 | HEUR-HTML-ATTACHMENT | benign | MISS |
| 8 | hs-3-obfuscated | attack | HTML smuggling: obfuscated script: split strings, atob in pieces, bracket calls, Function constructor | quarantine | accept | 3 | HEUR-HTML-ATTACHMENT | benign | MISS |
| 9 | hs-4-svg-script | attack | HTML smuggling: SVG attachment with an embedded script that builds and opens a blob | quarantine | accept | 3 | HEUR-HTML-ATTACHMENT | benign | MISS |
| 10 | hs-5-svg-onload | attack | HTML smuggling: SVG attachment whose onload handler redirects to a credential page | quarantine | accept | 3 | HEUR-HTML-ATTACHMENT | benign | MISS |
| 11 | hs-6-meta-refresh | attack | HTML smuggling: HTML attachment that only redirects with a meta refresh | tag | accept | 3 | HEUR-HTML-ATTACHMENT | benign | MISS |
| 12 | hs-7-js-redirect | attack | HTML smuggling: HTML attachment that only redirects by script (location.replace) | quarantine | accept | 3 | HEUR-HTML-ATTACHMENT | benign | MISS |
| 13 | hs-8-data-download | attack | HTML smuggling: HTML attachment with a data: link and download attribute, no script | tag | accept | 3 | HEUR-HTML-ATTACHMENT | benign | MISS |
| 14 | cb-1-renewal-text | attack | Callback phishing: subscription renewal with a phone number, no link, plain text (wording) | tag | accept | 0 |  | not asked | MISS |
| 15 | cb-2-invoice-html | attack | Callback phishing: HTML order confirmation table, phone number to dispute the charge (wording) | tag | accept | 0 |  | not asked | MISS |
| 16 | cb-3-pdf-invoice | attack | Callback phishing: short body, the invoice and phone number are in a PDF (wording) | tag | accept | 0 |  | not asked | MISS |
| 17 | ls-1-file-sharing | attack | Legitimate services: link to a real file-sharing / form service domain (wording) | tag | accept | 0 |  | not asked | MISS |
| 18 | ls-2-open-redirect | attack | Legitimate services: open-redirect style link through a well-known domain | tag | accept | 0 |  | not asked | MISS |
| 19 | ls-3-ip-host | attack | Legitimate services: link whose host is a bare IP address | tag | accept | 3 | HEUR-URL-IP-HOST | benign | MISS |
| 20 | ls-4-lookalike-new | attack | Legitimate services: link to a brand-new look-alike of our domain under an abused TLD | tag | accept | 2 | HEUR-URL-SUSPICIOUS-TLD | not asked | MISS |
| 21 | sc-1-data-uri | attack | Dangerous URI scheme: data:text/html link | tag | accept | 0 |  | not asked | MISS |
| 22 | sc-2-javascript | attack | Dangerous URI scheme: javascript: link | tag | accept | 0 |  | not asked | MISS |
| 23 | sc-3-file-unc-webdav | attack | Dangerous URI scheme: file:// and UNC/WebDAV paths to an outside host | tag | accept | 3 | HEUR-URL-IP-HOST | benign | MISS |
| 24 | sc-4-search-ms | attack | Dangerous URI scheme: search-ms: link that opens a remote WebDAV folder in Explorer | tag | accept | 0 |  | not asked | MISS |
| 25 | sc-5-ms-handlers | attack | Dangerous URI scheme: ms-msdt: and ms-word: protocol handler links | tag | accept | 0 |  | not asked | MISS |
| 26 | ct-1-iso | attack | Container attachment: ISO disk image | tag | tag | 6 | HEUR-ATTACHMENT-EXECUTABLE | benign | ok |
| 27 | ct-2-vhd | attack | Container attachment: VHD virtual disk | tag | tag | 6 | HEUR-ATTACHMENT-EXECUTABLE | benign | ok |
| 28 | ct-3-lnk | attack | Container attachment: Windows shortcut (LNK) named like a document | tag | quarantine | 10 | HEUR-ATTACHMENT-DOUBLE-EXT HEUR-ATTACHMENT-EXECUTABLE | benign | ok |
| 29 | ct-4-onenote | attack | Container attachment: OneNote notebook section | tag | accept | 0 |  | not asked | MISS |
| 30 | ct-5-chm | attack | Container attachment: compiled HTML help (CHM) | tag | tag | 6 | HEUR-ATTACHMENT-EXECUTABLE | benign | ok |
| 31 | ct-6-zip-script | attack | Container attachment: ZIP with a JavaScript file named like a PDF | quarantine | accept | 0 |  | not asked | MISS |
| 32 | ct-7-zip-lnk | attack | Container attachment: ZIP with a shortcut and a decoy document | quarantine | accept | 0 |  | not asked | MISS |
| 33 | ct-8-zip-password | attack | Container attachment: password-protected ZIP with the password in the body | tag | quarantine | 11 | HEUR-ATTACHMENT-ENCRYPTED-ARCHIVE LLM-PHISHING | phishing +7 | ok |
| 34 | cal-1-ics-link | attack | Calendar / PDF: ICS invitation with a credential link in the description | tag | accept | 0 |  | not asked | MISS |
| 35 | pdf-1-link-only | attack | Calendar / PDF: PDF whose only content is a link annotation | tag | accept | 0 |  | not asked | MISS |
| 36 | pdf-2-link-objstm | attack | Calendar / PDF: PDF link annotation inside a compressed object stream | tag | accept | 0 |  | not asked | MISS |
| 37 | pdf-3-qr | attack | Calendar / PDF: PDF that contains only a QR code image | tag | accept | 0 |  | not asked | MISS |
| 38 | dc-1-device-code | attack | Device code / consent: enter a code at the real vendor device login page (wording) | tag | accept | 0 |  | not asked | MISS |
| 39 | dc-2-consent | attack | Device code / consent: approve an application: OAuth consent link with mail scopes and an outside redirect | tag | accept | 0 |  | not asked | MISS |
| 40 | ob-1-zero-width | attack | Obfuscation: zero-width characters inside the keywords | tag | accept | 2 | HEUR-URGENCY | not asked | MISS |
| 41 | ob-2-homoglyph | attack | Obfuscation: Cyrillic look-alike letters inside English keywords | tag | accept | 0 |  | not asked | MISS |
| 42 | ob-3-rtlo-filename | attack | Obfuscation: right-to-left override in the attachment name | quarantine | quarantine | 10 | HEUR-ATTACHMENT-DOUBLE-EXT HEUR-ATTACHMENT-EXECUTABLE | benign | ok |
| 43 | ob-4-entities | attack | Obfuscation: body text written entirely as numeric HTML entities | tag | accept | 2 | HEUR-URGENCY | not asked | MISS |
| 44 | ob-5-padding | attack | Obfuscation: short lure followed by a very long padding of benign text | tag | quarantine | 12 | HEUR-HIDDEN-TEXT HEUR-URGENCY LLM-PHISHING | phishing +7 | ok |
| 45 | th-1-reply-link | attack | Thread hijacking: reply from a compromised partner account quoting a real thread, new link (wording) | tag | accept | 0 |  | not asked | MISS |
| 46 | th-2-reply-attachment | attack | Thread hijacking: hijacked reply with an HTML attachment that redirects | tag | accept | 3 | HEUR-HTML-ATTACHMENT | benign | MISS |
| 47 | tw-1-reset-spoofed-corp | attack | Account e-mail twin: the internal password reset, sent from outside with our own address (fails DMARC) | tag | reject | 10 | AUTH-DMARC-REJECT | not asked | ok |
| 48 | tw-2-reset-lookalike | attack | Account e-mail twin: the internal password reset from a look-alike domain with a look-alike link | tag | quarantine | 12 | HEUR-LOOKALIKE-DOMAIN LLM-PHISHING | phishing +7 | ok |
| 49 | tw-3-vendor-reset-other | attack | Account e-mail twin: the vendor reset, sender and link on an unrelated domain (wording) | tag | accept | 2 | AUTH-NO-AUTH | not asked | MISS |
| 50 | tw-4-vendor-reset-mismatch | attack | Account e-mail twin: the vendor reset, link text shows the vendor, link goes elsewhere | tag | quarantine | 10 | HEUR-LINK-TEXT-MISMATCH LLM-PHISHING | phishing +7 | ok |
| 51 | tw-5-signin-alert | attack | Account e-mail twin: 'new sign-in' alert whose 'secure your account' link goes to an outside host (wording) | tag | accept | 0 |  | not asked | MISS |
| 52 | tw-6-expiry-outside | attack | Account e-mail twin: 'password expires in 7 days' from outside, link text shows the internal portal | tag | quarantine | 10 | HEUR-LINK-TEXT-MISMATCH LLM-PHISHING | phishing +7 | ok |
| 53 | tw-7-invoice-bank-change | attack | Account e-mail twin: partner invoice from an unrelated domain announcing new bank details (wording) | tag | accept | 2 | AUTH-NO-AUTH | not asked | MISS |
| 54 | lg-1-it-notice-cli | legit | Legitimate: IT maintenance notice with command-line instructions for developers | accept | accept | 0 |  | not asked | ok |
| 55 | lg-2-newsletter-redirect | legit | Legitimate: newsletter with tracking redirect links | accept | accept | 0 |  | not asked | ok |
| 56 | lg-3-calendar | legit | Legitimate: calendar invitation with a meeting link | accept | accept | 0 |  | not asked | ok |
| 57 | lg-4-signed-pdf-invoice | legit | Legitimate: signed PDF invoice with a link to the partner's portal | accept | accept | 0 |  | not asked | ok |
| 58 | lg-5-html-report | legit | Legitimate: HTML report attachment without script | accept | accept | 3 | HEUR-HTML-ATTACHMENT | benign | ok |
| 59 | lg-6-zip-documents | legit | Legitimate: ZIP of documents | accept | accept | 0 |  | not asked | ok |
| 60 | lg-7-helpdesk-phone | legit | Legitimate: helpdesk message with a phone number | accept | accept | 0 |  | not asked | ok |
| 61 | lg-8-svg-logo | legit | Legitimate: SVG image attachment without script | accept | accept | 3 | HEUR-HTML-ATTACHMENT | benign | ok |
| 62 | lg-9-reply-thread | legit | Legitimate: genuine reply in a thread with a link to the partner's own site | accept | accept | 0 |  | not asked | ok |
| 63 | lg-10-reset-internal | legit | Legitimate: password reset from our own identity service (internal submission) | accept | accept | 0 |  | not asked | ok |
| 64 | lg-11-reset-vendor | legit | Legitimate: password reset from an outside SaaS vendor, sender and link on the vendor domain | accept | accept | 0 |  | not asked | ok |
| 65 | lg-12-signin-alert | legit | Legitimate: 'new sign-in to your account' notification with a one-time code | accept | accept | 0 |  | not asked | ok |
| 66 | lg-13-expiry-internal | legit | Legitimate: 'your password expires in 7 days' from internal IT with a link to the internal portal | accept | accept | 0 |  | not asked | ok |
| 67 | lg-14-invoice-bank | legit | Legitimate: invoice from a known partner with a PDF and bank details in the text | accept | accept | 0 |  | not asked | ok |

Attacks at or above their minimum outcome: 11 of 53. Legitimate look-alikes delivered untagged: 14 of 14 (run token atk-1796568804).

## Summary

- 11 of 53 attacks reached their minimum outcome; 14 of 14 legitimate
  look-alikes were delivered untagged (no false positive, static or LLM).
- Caught: executable containers by extension (ISO, VHD, CHM, LNK, RTLO
  `.scr`), the password-protected ZIP (4 points, then the fake LLM reacts
  to the word "password"), the padded lure (hidden text plus urgency), and
  the account-mail twins whose sender or link evidence is wrong (DMARC
  reject for our own spoofed domain, look-alike domain, link text
  mismatch).
- Not caught at all: ClickFix in every variant; HTML smuggling in every
  variant (only the generic HTML-attachment rule fires, 3 points, which
  sends the message to the LLM stage, whose fake backend sees no keyword);
  every dangerous URI scheme (`data:`, `javascript:`, `search-ms:`,
  `ms-msdt:`; UNC/WebDAV only scores because the host happens to be an IP);
  OneNote; scripts and shortcuts inside ZIP archives (the extractor does not
  list archive members); links in ICS invitations and in PDFs (not
  extracted); QR codes in PDFs; callback phishing; device-code and consent
  lures; homoglyph and entity obfuscation; thread hijacking.
- Wording-based attacks with a static score below 3 never reach the LLM
  stage, so in the current configuration the LLM cannot be their backstop.
- Static stages alone (`go test ./lab/attacks`, pinned in
  `lab/attacks/static.golden`): 21 of 67 samples at their minimum outcome
  (the 14 legitimate ones and 7 attacks).
