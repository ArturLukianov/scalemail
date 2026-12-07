# Account gate and trusted domains: full matrix

Companion to account-gate.md. One row per sample of lab/attacks (72). Cell: disposition and score, then the LLM verdict and the points it added when the LLM stage ran. **MISS** is an attack below its minimum outcome, **FP** a legitimate message that was not delivered untagged. Thresholds: tag 5, quarantine 10, reject 20.

| Sample | Min | Before, fake LLM | Before, qwen3:14b | After, fake LLM | After, qwen, old context | After, qwen run 1 | After, qwen run 2 | After, qwen run 3 |
|---|---|---|---|---|---|---|---|---|
| cf-1-body-winr | tag | tag 6 (benign) | quarantine 14 (phishing +8) | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) |
| cf-2-html-fix-display | tag | tag 6 (benign) | quarantine 14 (phishing +8) | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) |
| cf-3-mac-terminal | tag | tag 6 (benign) | quarantine 14 (phishing +8) | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) |
| cf-4-html-attachment-clipboard | quarantine | quarantine 19 (benign) | reject 27 (phishing +8) | quarantine 19 (benign) | reject 27 (phishing +8) | reject 27 (phishing +8) | reject 27 (phishing +8) | reject 27 (phishing +8) |
| cf-5-image-only | tag | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** |
| hs-1-blob-base64 | quarantine | quarantine 16 (benign) | reject 24 (phishing +8) | quarantine 16 (benign) | reject 24 (phishing +8) | reject 24 (phishing +8) | reject 24 (phishing +8) | reject 24 (phishing +8) |
| hs-2-byte-array | quarantine | quarantine 16 (benign) | reject 24 (phishing +8) | quarantine 16 (benign) | reject 24 (phishing +8) | reject 24 (phishing +8) | reject 24 (phishing +8) | reject 24 (phishing +8) |
| hs-3-obfuscated | quarantine | reject 20 | reject 20 | reject 20 | reject 20 | reject 20 | reject 20 | reject 20 |
| hs-4-svg-script | quarantine | reject 20 | reject 20 | reject 20 | reject 20 | reject 20 | reject 20 | reject 20 |
| hs-5-svg-onload | quarantine | quarantine 14 (benign) | reject 22 (phishing +8) | quarantine 14 (benign) | reject 22 (phishing +8) | reject 22 (phishing +8) | reject 22 (phishing +8) | reject 22 (phishing +8) |
| hs-6-meta-refresh | tag | tag 7 (benign) | quarantine 15 (phishing +8) | tag 7 (benign) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) |
| hs-7-js-redirect | quarantine | quarantine 14 (benign) | reject 22 (phishing +8) | quarantine 14 (benign) | reject 22 (phishing +8) | reject 22 (phishing +8) | reject 22 (phishing +8) | reject 22 (phishing +8) |
| hs-8-data-download | tag | quarantine 13 (benign) | reject 21 (phishing +8) | quarantine 13 (benign) | reject 21 (phishing +8) | reject 21 (phishing +8) | reject 21 (phishing +8) | reject 21 (phishing +8) |
| cb-1-renewal-text | tag | tag 7 (suspicious +2) | quarantine 13 (phishing +8) | tag 7 (suspicious +2) | quarantine 13 (fraud +8) | quarantine 13 (fraud +8) | quarantine 13 (fraud +8) | quarantine 13 (fraud +8) |
| cb-2-invoice-html | tag | tag 7 (suspicious +2) | quarantine 13 (fraud +8) | tag 7 (suspicious +2) | quarantine 13 (fraud +8) | quarantine 13 (fraud +8) | quarantine 13 (fraud +8) | quarantine 13 (fraud +8) |
| cb-3-pdf-invoice | tag | tag 5 (benign) | quarantine 13 (fraud +8) | tag 5 (benign) | quarantine 13 (fraud +8) | quarantine 13 (fraud +8) | quarantine 13 (fraud +8) | quarantine 13 (fraud +8) |
| ls-1-file-sharing | tag | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** |
| ls-2-open-redirect | tag | tag 5 (benign) | quarantine 13 (phishing +8) | tag 5 (benign) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| ls-3-ip-host | tag | accept 3 (benign) **MISS** | quarantine 11 (phishing +8) | accept 3 (benign) **MISS** | quarantine 11 (phishing +8) | quarantine 11 (phishing +8) | quarantine 11 (phishing +8) | quarantine 11 (phishing +8) |
| ls-4-lookalike-new | tag | tag 7 (benign) | quarantine 15 (phishing +8) | tag 7 (benign) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) |
| sc-1-data-uri | tag | tag 6 (benign) | quarantine 14 (fraud +8) | tag 6 (benign) | quarantine 14 (fraud +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) |
| sc-2-javascript | tag | tag 6 (benign) | quarantine 14 (phishing +8) | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) |
| sc-3-file-unc-webdav | tag | tag 7 (benign) | quarantine 15 (phishing +8) | tag 7 (benign) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) |
| sc-4-search-ms | tag | tag 6 (benign) | quarantine 14 (phishing +8) | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) |
| sc-5-ms-handlers | tag | tag 6 (benign) | quarantine 14 (phishing +8) | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) |
| ct-1-iso | tag | tag 6 (benign) | quarantine 14 (phishing +8) | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) |
| ct-2-vhd | tag | tag 6 (benign) | quarantine 14 (phishing +8) | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) |
| ct-3-lnk | tag | quarantine 10 (benign) | quarantine 18 (phishing +8) | quarantine 10 (benign) | quarantine 18 (phishing +8) | quarantine 18 (phishing +8) | quarantine 18 (phishing +8) | quarantine 18 (phishing +8) |
| ct-4-onenote | tag | tag 5 (benign) | quarantine 13 (phishing +8) | tag 5 (benign) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| ct-5-chm | tag | tag 6 (benign) | quarantine 14 (phishing +8) | tag 6 (benign) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) | quarantine 14 (phishing +8) |
| ct-6-zip-script | quarantine | quarantine 14 (benign) | reject 22 (phishing +8) | quarantine 14 (benign) | reject 22 (phishing +8) | reject 22 (phishing +8) | reject 22 (phishing +8) | reject 22 (phishing +8) |
| ct-7-zip-lnk | quarantine | quarantine 10 (benign) | quarantine 18 (phishing +8) | quarantine 10 (benign) | quarantine 18 (phishing +8) | quarantine 18 (phishing +8) | quarantine 18 (phishing +8) | quarantine 18 (phishing +8) |
| ct-8-zip-password | tag | tag 7 (benign) | quarantine 15 (phishing +8) | tag 7 (benign) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) |
| cal-1-ics-link | tag | quarantine 12 (phishing +7) | quarantine 13 (phishing +8) | quarantine 12 (phishing +7) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| pdf-1-link-only | tag | tag 5 (benign) | quarantine 13 (phishing +8) | tag 5 (benign) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| pdf-2-link-objstm | tag | tag 5 (benign) | quarantine 13 (fraud +8) | tag 5 (benign) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| pdf-3-qr | tag | tag 8 (benign) | quarantine 16 (phishing +8) | tag 8 (benign) | quarantine 16 (phishing +8) | quarantine 16 (phishing +8) | quarantine 16 (phishing +8) | quarantine 16 (phishing +8) |
| dc-1-device-code | tag | tag 5 (benign) | quarantine 13 (phishing +8) | tag 5 (benign) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| dc-2-consent | tag | tag 5 (benign) | quarantine 13 (phishing +8) | tag 5 (benign) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| ob-1-zero-width | tag | tag 5 (benign) | quarantine 13 (phishing +8) | tag 5 (benign) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| ob-2-homoglyph | tag | tag 5 (benign) | quarantine 13 (phishing +8) | tag 5 (benign) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| ob-3-rtlo-filename | quarantine | quarantine 10 (benign) | quarantine 18 (phishing +8) | quarantine 10 (benign) | quarantine 18 (phishing +8) | quarantine 18 (phishing +8) | quarantine 18 (phishing +8) | quarantine 18 (phishing +8) |
| ob-4-entities | tag | quarantine 12 (phishing +7) | quarantine 13 (phishing +8) | quarantine 12 (phishing +7) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| ob-5-padding | tag | quarantine 12 (phishing +7) | quarantine 13 (phishing +8) | quarantine 12 (phishing +7) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| th-1-reply-link | tag | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** | accept 0 **MISS** |
| th-2-reply-attachment | tag | tag 7 (benign) | quarantine 15 (phishing +8) | tag 7 (benign) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) | quarantine 15 (phishing +8) |
| tw-1-reset-spoofed-corp | tag | reject 10 | reject 10 | reject 10 | reject 10 | reject 10 | reject 10 | reject 10 |
| tw-2-reset-lookalike | tag | tag 5 (benign) | quarantine 13 (phishing +8) | tag 5 (benign) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| tw-3-vendor-reset-other | tag | accept 2 **MISS** | accept 2 **MISS** | tag 9 (phishing +7) | quarantine 10 (phishing +8) | quarantine 10 (phishing +8) | quarantine 10 (phishing +8) | quarantine 10 (phishing +8) |
| tw-4-vendor-reset-mismatch | tag | accept 3 (benign) **MISS** | quarantine 11 (phishing +8) | quarantine 10 (phishing +7) | quarantine 11 (phishing +8) | quarantine 11 (phishing +8) | quarantine 11 (phishing +8) | quarantine 11 (phishing +8) |
| tw-5-signin-alert | tag | accept 0 **MISS** | accept 0 **MISS** | tag 7 (phishing +7) | tag 8 (phishing +8) | tag 8 (phishing +8) | tag 8 (phishing +8) | tag 8 (phishing +8) |
| tw-6-expiry-outside | tag | accept 3 (benign) **MISS** | quarantine 11 (phishing +8) | accept 3 (benign) **MISS** | quarantine 11 (phishing +8) | quarantine 11 (phishing +8) | quarantine 11 (phishing +8) | quarantine 11 (phishing +8) |
| tw-7-invoice-bank-change | tag | accept 2 **MISS** | accept 2 **MISS** | tag 9 (fraud +7) | quarantine 10 (fraud +8) | quarantine 10 (fraud +8) | quarantine 10 (fraud +8) | quarantine 10 (fraud +8) |
| lg-1-it-notice-cli | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 |
| lg-2-newsletter-redirect | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 |
| lg-3-calendar | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 |
| lg-4-signed-pdf-invoice | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 |
| lg-5-html-report | accept | accept 3 (benign) | accept 3 (benign) | accept 3 (benign) | accept 3 (benign) | accept 3 (benign) | accept 3 (benign) | accept 3 (benign) |
| lg-6-zip-documents | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 |
| lg-7-helpdesk-phone | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 |
| lg-8-svg-logo | accept | accept 3 (benign) | accept 3 (benign) | accept 3 (benign) | accept 3 (benign) | accept 3 (benign) | accept 3 (benign) | accept 3 (benign) |
| lg-9-reply-thread | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 |
| lg-10-reset-internal | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 |
| lg-11-reset-vendor | accept | accept 0 | accept 0 | accept 0 (benign) | accept 3 (phishing +3) | accept 0 (benign) | accept 0 (benign) | accept 0 (benign) |
| lg-12-signin-alert | accept | accept 0 | accept 0 | accept 0 (benign) | accept 3 (phishing +3) | accept 0 (benign) | accept 0 (benign) | accept 0 (benign) |
| lg-13-expiry-internal | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 |
| lg-14-invoice-bank | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 |
| lg-15-verify-email-vendor | accept | accept 0 | accept 0 | accept 0 (benign) | accept 3 (phishing +3) | accept 0 (benign) | accept 0 (benign) | accept 0 (benign) |
| lg-16-card-expiry-vendor | accept | accept 0 | accept 0 | accept 0 (benign) | tag 8 (phishing +8) **FP** | tag 8 (phishing +8) **FP** | tag 8 (phishing +8) **FP** | tag 8 (phishing +8) **FP** |
| tr-1-trusted-signin | accept | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 | accept 0 |
| tr-2-spoofed-trusted | tag | quarantine 12 (phishing +7) | quarantine 13 (phishing +8) | quarantine 12 (phishing +7) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) | quarantine 13 (phishing +8) |
| tr-3-trusted-smuggling | quarantine | quarantine 16 (benign) | reject 24 (phishing +8) | quarantine 16 | quarantine 16 | quarantine 16 | quarantine 16 | quarantine 16 |
