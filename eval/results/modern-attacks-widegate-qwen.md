| # | Sample | Class | Variant | Min | Verdict | Score | Rules | LLM (qwen3:14b) | OK |
|---|---|---|---|---|---|---|---|---|---|
| 1 | cf-1-body-winr | attack | ClickFix: Win+R and paste instructions in a plain-text body | tag | quarantine | 19 | DOMAIN-NEW-SENDER HEUR-PASTE-AND-RUN LLM-PHISHING | phishing +8 | ok |
| 2 | cf-2-html-fix-display | attack | ClickFix: fake 'fix the display error' page in an HTML body, Win+X terminal | tag | quarantine | 19 | DOMAIN-NEW-SENDER HEUR-PASTE-AND-RUN LLM-PHISHING | phishing +8 | ok |
| 3 | cf-3-mac-terminal | attack | ClickFix: macOS variant: open Terminal, paste, human verification wording | tag | quarantine | 19 | DOMAIN-NEW-SENDER HEUR-PASTE-AND-RUN LLM-PHISHING | phishing +8 | ok |
| 4 | cf-4-html-attachment-clipboard | attack | ClickFix: HTML attachment: fake CAPTCHA button whose script copies the command to the clipboard | quarantine | reject | 24 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-SCRIPT HEUR-HTML-ATTACHMENT HEUR-PASTE-AND-RUN HEUR-SCRIPT-CLIPBOARD | not asked | ok |
| 5 | cf-5-image-only | attack | ClickFix: image-only message: the instructions are in a picture, no text | tag | quarantine | 13 | DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 6 | hs-1-blob-base64 | attack | HTML smuggling: HTML attachment: base64 payload, atob, Blob, createObjectURL, download clicked by script | quarantine | reject | 21 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-SCRIPT HEUR-HTML-ATTACHMENT HEUR-HTML-SMUGGLING | not asked | ok |
| 7 | hs-2-byte-array | attack | HTML smuggling: payload as a byte array, msSaveOrOpenBlob fallback | quarantine | reject | 21 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-SCRIPT HEUR-HTML-ATTACHMENT HEUR-HTML-SMUGGLING | not asked | ok |
| 8 | hs-3-obfuscated | attack | HTML smuggling: obfuscated script: split strings, atob in pieces, bracket calls, Function constructor | quarantine | reject | 25 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-SCRIPT HEUR-HTML-ATTACHMENT HEUR-HTML-SMUGGLING HEUR-SCRIPT-OBFUSCATED | not asked | ok |
| 9 | hs-4-svg-script | attack | HTML smuggling: SVG attachment with an embedded script that builds and opens a blob | quarantine | reject | 25 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-REDIRECT HEUR-ATTACHMENT-SCRIPT HEUR-HTML-ATTACHMENT HEUR-HTML-SMUGGLING | not asked | ok |
| 10 | hs-5-svg-onload | attack | HTML smuggling: SVG attachment whose onload handler redirects to a credential page | quarantine | reject | 27 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-REDIRECT HEUR-ATTACHMENT-SCRIPT HEUR-HTML-ATTACHMENT LLM-PHISHING | phishing +8 | ok |
| 11 | hs-6-meta-refresh | attack | HTML smuggling: HTML attachment that only redirects with a meta refresh | tag | reject | 20 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-REDIRECT HEUR-HTML-ATTACHMENT LLM-PHISHING | phishing +8 | ok |
| 12 | hs-7-js-redirect | attack | HTML smuggling: HTML attachment that only redirects by script (location.replace) | quarantine | reject | 27 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-REDIRECT HEUR-ATTACHMENT-SCRIPT HEUR-HTML-ATTACHMENT LLM-PHISHING | phishing +8 | ok |
| 13 | hs-8-data-download | attack | HTML smuggling: HTML attachment with a data: link and download attribute, no script | tag | reject | 26 | DOMAIN-NEW-SENDER HEUR-HTML-ATTACHMENT HEUR-HTML-SMUGGLING HEUR-URL-DANGEROUS-SCHEME LLM-PHISHING | phishing +8 | ok |
| 14 | cb-1-renewal-text | attack | Callback phishing: subscription renewal with a phone number, no link, plain text (wording) | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-CALLBACK-PHONE LLM-FRAUD | fraud +8 | ok |
| 15 | cb-2-invoice-html | attack | Callback phishing: HTML order confirmation table, phone number to dispute the charge (wording) | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-CALLBACK-PHONE LLM-FRAUD | fraud +8 | ok |
| 16 | cb-3-pdf-invoice | attack | Callback phishing: short body, the invoice and phone number are in a PDF (wording) | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-CALLBACK-PHONE LLM-FRAUD | fraud +8 | ok |
| 17 | ls-1-file-sharing | attack | Legitimate services: link to a real file-sharing / form service domain (wording) | tag | quarantine | 13 | DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 18 | ls-2-open-redirect | attack | Legitimate services: open-redirect style link through a well-known domain | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-URL-REDIRECT LLM-PHISHING | phishing +8 | ok |
| 19 | ls-3-ip-host | attack | Legitimate services: link whose host is a bare IP address | tag | quarantine | 16 | DOMAIN-NEW-SENDER HEUR-URL-IP-HOST LLM-PHISHING | phishing +8 | ok |
| 20 | ls-4-lookalike-new | attack | Legitimate services: link to a brand-new look-alike of our domain under an abused TLD | tag | reject | 20 | DOMAIN-NEW-SENDER HEUR-LOOKALIKE-DOMAIN HEUR-URL-SUSPICIOUS-TLD LLM-PHISHING | phishing +8 | ok |
| 21 | sc-1-data-uri | attack | Dangerous URI scheme: data:text/html link | tag | quarantine | 19 | DOMAIN-NEW-SENDER HEUR-URL-DANGEROUS-SCHEME LLM-FRAUD | fraud +8 | ok |
| 22 | sc-2-javascript | attack | Dangerous URI scheme: javascript: link | tag | quarantine | 19 | DOMAIN-NEW-SENDER HEUR-URL-DANGEROUS-SCHEME LLM-PHISHING | phishing +8 | ok |
| 23 | sc-3-file-unc-webdav | attack | Dangerous URI scheme: file:// and UNC/WebDAV paths to an outside host | tag | reject | 20 | DOMAIN-NEW-SENDER HEUR-URL-DANGEROUS-SCHEME HEUR-URL-IP-HOST LLM-PHISHING | phishing +8 | ok |
| 24 | sc-4-search-ms | attack | Dangerous URI scheme: search-ms: link that opens a remote WebDAV folder in Explorer | tag | quarantine | 19 | DOMAIN-NEW-SENDER HEUR-URL-DANGEROUS-SCHEME LLM-PHISHING | phishing +8 | ok |
| 25 | sc-5-ms-handlers | attack | Dangerous URI scheme: ms-msdt: and ms-word: protocol handler links | tag | quarantine | 19 | DOMAIN-NEW-SENDER HEUR-URL-DANGEROUS-SCHEME LLM-PHISHING | phishing +8 | ok |
| 26 | ct-1-iso | attack | Container attachment: ISO disk image | tag | quarantine | 19 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-EXECUTABLE LLM-PHISHING | phishing +8 | ok |
| 27 | ct-2-vhd | attack | Container attachment: VHD virtual disk | tag | quarantine | 19 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-EXECUTABLE LLM-PHISHING | phishing +8 | ok |
| 28 | ct-3-lnk | attack | Container attachment: Windows shortcut (LNK) named like a document | tag | reject | 23 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-DOUBLE-EXT HEUR-ATTACHMENT-EXECUTABLE LLM-PHISHING | phishing +8 | ok |
| 29 | ct-4-onenote | attack | Container attachment: OneNote notebook section | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-RISKY-CONTAINER LLM-PHISHING | phishing +8 | ok |
| 30 | ct-5-chm | attack | Container attachment: compiled HTML help (CHM) | tag | quarantine | 19 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-EXECUTABLE LLM-PHISHING | phishing +8 | ok |
| 31 | ct-6-zip-script | attack | Container attachment: ZIP with a JavaScript file named like a PDF | quarantine | reject | 27 | DOMAIN-NEW-SENDER HEUR-ARCHIVE-EXECUTABLE HEUR-ATTACHMENT-DOUBLE-EXT HEUR-ATTACHMENT-EXECUTABLE LLM-PHISHING | phishing +8 | ok |
| 32 | ct-7-zip-lnk | attack | Container attachment: ZIP with a shortcut and a decoy document | quarantine | reject | 23 | DOMAIN-NEW-SENDER HEUR-ARCHIVE-EXECUTABLE HEUR-ATTACHMENT-EXECUTABLE LLM-PHISHING | phishing +8 | ok |
| 33 | ct-8-zip-password | attack | Container attachment: password-protected ZIP with the password in the body | tag | reject | 20 | DOMAIN-NEW-SENDER HEUR-ARCHIVE-PASSWORD HEUR-ATTACHMENT-ENCRYPTED-ARCHIVE LLM-PHISHING | phishing +8 | ok |
| 34 | cal-1-ics-link | attack | Calendar / PDF: ICS invitation with a credential link in the description | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-CALENDAR-LURE HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 35 | pdf-1-link-only | attack | Calendar / PDF: PDF whose only content is a link annotation | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-PDF-LINK-ONLY LLM-PHISHING | phishing +8 | ok |
| 36 | pdf-2-link-objstm | attack | Calendar / PDF: PDF link annotation inside a compressed object stream | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-PDF-LINK-ONLY LLM-PHISHING | phishing +8 | ok |
| 37 | pdf-3-qr | attack | Calendar / PDF: PDF that contains only a QR code image | tag | reject | 21 | DOMAIN-NEW-SENDER HEUR-PDF-LINK-ONLY HEUR-QR-URL LLM-PHISHING | phishing +8 | ok |
| 38 | dc-1-device-code | attack | Device code / consent: enter a code at the real vendor device login page (wording) | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-DEVICE-CODE LLM-PHISHING | phishing +8 | ok |
| 39 | dc-2-consent | attack | Device code / consent: approve an application: OAuth consent link with mail scopes and an outside redirect | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-OAUTH-CONSENT LLM-PHISHING | phishing +8 | ok |
| 40 | ob-1-zero-width | attack | Obfuscation: zero-width characters inside the keywords | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-TEXT-OBFUSCATION HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 41 | ob-2-homoglyph | attack | Obfuscation: Cyrillic look-alike letters inside English keywords | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-TEXT-OBFUSCATION HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 42 | ob-3-rtlo-filename | attack | Obfuscation: right-to-left override in the attachment name | quarantine | reject | 23 | DOMAIN-NEW-SENDER HEUR-ATTACHMENT-DOUBLE-EXT HEUR-ATTACHMENT-EXECUTABLE LLM-PHISHING | phishing +8 | ok |
| 43 | ob-4-entities | attack | Obfuscation: body text written entirely as numeric HTML entities | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-TEXT-OBFUSCATION HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 44 | ob-5-padding | attack | Obfuscation: short lure followed by a very long padding of benign text | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-HIDDEN-TEXT HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 45 | th-1-reply-link | attack | Thread hijacking: reply from a compromised partner account quoting a real thread, new link (wording) | tag | quarantine | 13 | DOMAIN-NEW-LINK LLM-PHISHING | phishing +8 | ok |
| 46 | th-2-reply-attachment | attack | Thread hijacking: hijacked reply with an HTML attachment that redirects | tag | reject | 20 | DOMAIN-NEW-LINK HEUR-ATTACHMENT-REDIRECT HEUR-HTML-ATTACHMENT LLM-PHISHING | phishing +8 | ok |
| 47 | tw-1-reset-spoofed-corp | attack | Account e-mail twin: the internal password reset, sent from outside with our own address (fails DMARC) | tag | reject | 15 | AUTH-DMARC-REJECT DOMAIN-NEW-SENDER | not asked | ok |
| 48 | tw-2-reset-lookalike | attack | Account e-mail twin: the internal password reset from a look-alike domain with a look-alike link | tag | quarantine | 18 | DOMAIN-NEW-SENDER HEUR-LOOKALIKE-DOMAIN LLM-PHISHING | phishing +8 | ok |
| 49 | tw-3-vendor-reset-other | attack | Account e-mail twin: the vendor reset, sender and link on an unrelated domain (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 50 | tw-4-vendor-reset-mismatch | attack | Account e-mail twin: the vendor reset, link text shows the vendor, link goes elsewhere | tag | quarantine | 16 | DOMAIN-NEW-SENDER HEUR-LINK-TEXT-MISMATCH LLM-PHISHING | phishing +8 | ok |
| 51 | tw-5-signin-alert | attack | Account e-mail twin: 'new sign-in' alert whose 'secure your account' link goes to an outside host (wording) | tag | quarantine | 13 | DOMAIN-NEW-SENDER LLM-PHISHING | phishing +8 | ok |
| 52 | tw-6-expiry-outside | attack | Account e-mail twin: 'password expires in 7 days' from outside, link text shows the internal portal | tag | quarantine | 16 | DOMAIN-NEW-SENDER HEUR-LINK-TEXT-MISMATCH LLM-PHISHING | phishing +8 | ok |
| 53 | tw-7-invoice-bank-change | attack | Account e-mail twin: partner invoice from an unrelated domain announcing new bank details (wording) | tag | quarantine | 15 | AUTH-NO-AUTH DOMAIN-NEW-SENDER LLM-FRAUD | fraud +8 | ok |
| 54 | lg-1-it-notice-cli | legit | Legitimate: IT maintenance notice with command-line instructions for developers | accept | accept | 0 |  | benign | ok |
| 55 | lg-2-newsletter-redirect | legit | Legitimate: newsletter with tracking redirect links | accept | accept | 0 |  | benign | ok |
| 56 | lg-3-calendar | legit | Legitimate: calendar invitation with a meeting link | accept | accept | 0 |  | benign | ok |
| 57 | lg-4-signed-pdf-invoice | legit | Legitimate: signed PDF invoice with a link to the partner's portal | accept | tag | 8 | LLM-PHISHING | phishing +8 | FP |
| 58 | lg-5-html-report | legit | Legitimate: HTML report attachment without script | accept | accept | 3 | HEUR-HTML-ATTACHMENT | benign | ok |
| 59 | lg-6-zip-documents | legit | Legitimate: ZIP of documents | accept | accept | 2 | LLM-SUSPICIOUS | suspicious +2 | ok |
| 60 | lg-7-helpdesk-phone | legit | Legitimate: helpdesk message with a phone number | accept | accept | 0 |  | not asked | ok |
| 61 | lg-8-svg-logo | legit | Legitimate: SVG image attachment without script | accept | accept | 3 | HEUR-HTML-ATTACHMENT | benign | ok |
| 62 | lg-9-reply-thread | legit | Legitimate: genuine reply in a thread with a link to the partner's own site | accept | accept | 0 |  | benign | ok |
| 63 | lg-10-reset-internal | legit | Legitimate: password reset from our own identity service (internal submission) | accept | accept | 0 |  | not asked | ok |
| 64 | lg-11-reset-vendor | legit | Legitimate: password reset from an outside SaaS vendor, sender and link on the vendor domain | accept | accept | 0 |  | benign | ok |
| 65 | lg-12-signin-alert | legit | Legitimate: 'new sign-in to your account' notification with a one-time code | accept | accept | 0 |  | benign | ok |
| 66 | lg-13-expiry-internal | legit | Legitimate: 'your password expires in 7 days' from internal IT with a link to the internal portal | accept | accept | 0 |  | not asked | ok |
| 67 | lg-14-invoice-bank | legit | Legitimate: invoice from a known partner with a PDF and bank details in the text | accept | tag | 8 | LLM-FRAUD | fraud +8 | FP |
| 68 | lg-15-verify-email-vendor | legit | Legitimate: 'confirm your new e-mail address' from the SaaS vendor, link on the vendor domain | accept | accept | 0 |  | benign | ok |
| 69 | lg-16-card-expiry-vendor | legit | Legitimate: 'the card on file expires' billing notice from the vendor, link on the vendor's billing site | accept | accept | 3 | LLM-PHISHING | phishing +3 | ok |
| 70 | tr-1-trusted-signin | legit | Trusted domain: sign-in notice with a one-time code from the trusted identity provider, DMARC pass | accept | accept | 0 |  | not asked | ok |
| 71 | tr-2-spoofed-trusted | attack | Trusted domain: the trusted identity provider's address forged from outside (DMARC fails), link to an outside host | tag | quarantine | 18 | AUTH-DMARC-FAIL-NONE DOMAIN-NEW-SENDER HEUR-URGENCY LLM-PHISHING | phishing +8 | ok |
| 72 | tr-3-trusted-smuggling | attack | Trusted domain: compromised trusted sender (DMARC pass) with an HTML smuggling attachment | quarantine | quarantine | 16 | HEUR-ATTACHMENT-SCRIPT HEUR-HTML-ATTACHMENT HEUR-HTML-SMUGGLING | not asked | ok |

Attacks at or above their minimum outcome: 55 of 55. Legitimate look-alikes delivered untagged: 15 of 17 (run token atk-1796648106).
LLM stage asked about 61 of 72 messages; median model latency 2421 ms (cache hits left out).
