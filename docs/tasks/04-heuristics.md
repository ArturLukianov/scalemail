You are working on Scalemail, a mail filtering gateway written in Go for a
university course project. Read `docs/architecture.md` first: it is the
contract, and the paths marked frozen there must not be changed. If the
contract blocks you, stop and report what is missing instead of changing it.
Work only in the paths this task names. Finish with `make test` passing and a
short report: what you built, what you decided, what is left open.

# Task 4: phishing heuristics

## Goal
Catch what authentication cannot: mail that is technically valid but written
to deceive. Works only on artifacts and headers produced earlier (task 2); it
makes no network requests.

## Build
`internal/plugins/heuristics`, built-in `heuristics`, phase `cheap`. Each
rule is a small function with its own ID, so rules can be listed, tested and
switched off individually through settings (`disable: [RULE-ID]`, and score
overrides).

Start with these rules; add others you can justify, and give each a short
description for `PluginInfo.Rules`:

- `HEUR-DISPLAY-NAME-SPOOF`: display name equals one of `protected_names` or
  contains an e-mail address of a protected domain, while the real address is
  elsewhere.
- `HEUR-LOOKALIKE-DOMAIN`: sender or link domain is close to a protected
  domain but not equal: same confusable skeleton (`attrs.skeleton`), small
  edit distance, or protected name as a label of another domain
  (`corp.test.evil.test`).
- `HEUR-REPLY-TO-MISMATCH`: Reply-To in another organisational domain than
  From.
- `HEUR-LINK-TEXT-MISMATCH`: link text shows one domain, the link goes to
  another.
- `HEUR-URL-IP-HOST`, `HEUR-URL-USERINFO` (`https://bank.com@evil.test/`),
  `HEUR-URL-PUNYCODE`, `HEUR-URL-SHORTENER` (built-in list),
  `HEUR-URL-SUSPICIOUS-TLD` (configurable list).
- `HEUR-ATTACHMENT-EXECUTABLE`, `HEUR-ATTACHMENT-DOUBLE-EXT`
  (`invoice.pdf.exe`), `HEUR-ATTACHMENT-TYPE-MISMATCH` (declared against
  detected type), `HEUR-ATTACHMENT-MACRO` (Office formats that can carry
  macros), `HEUR-ATTACHMENT-ENCRYPTED-ARCHIVE` when detectable from the
  header bytes.
- `HEUR-QR-URL`: a QR code carrying a URL.
- `HEUR-URGENCY`: wording that pressures the reader (credentials, payment,
  deadline), from a small configurable phrase list, low score.
- `HEUR-HTML-FORM`: a form or a password field in the body.
- `HEUR-HIDDEN-TEXT`: text meant for a filter and not for the reader
  (zero-size or white-on-white), which is also how prompt injections against
  an LLM filter are hidden. This one needs the raw HTML part; coordinate
  through an artifact attribute from the extractor if it exists, otherwise
  parse the HTML part here and say so in the report.

Scores: one rule alone should rarely reach the quarantine threshold (10);
two or three independent ones should. Explain the choices in the report.

## Acceptance
- Per rule: at least one fixture that fires and one near miss that does not.
- A set of ordinary legitimate messages (newsletter, reply chain, calendar
  invitation, message with a PDF) scores below the tag threshold.
- If task 2 has not landed, test with artifacts built by hand in the tests.

## Out of scope
Machine learning, reputation, anything needing the network.
