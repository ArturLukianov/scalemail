# LLM gate: narrow against wide, attacker on an aged domain

Model qwen3:14b (local, Ollama). Lab run with `LAB_EVIL_AGE_DAYS=1500` and
the domain-age file cache off (`cache_file: ""`), so the attacker's domain
gets no DOMAIN-NEW-SENDER score. Sample sets: `lab/attacks` English (55
attacks, 17 legitimate) and multilingual (44 attacks, 19 legitimate; Russian,
Chinese, Ukrainian, German; tuned and held-out together).

- Narrow gate: score 3 or more, or account topic, or an uncovered language
  with a link, QR code or attachment.
- Wide gate: score 3 or more, or account topic, or any inbound mail with a
  link, QR code or attachment.

Both exclude trusted senders and messages at score 20 or more.

| Set | Gate | Attacks at or above minimum | Legitimate delivered untagged | Model asked |
|---|---|---|---|---|
| English | narrow | 52 of 55 | 17 of 17 | 54 of 72 |
| English | wide | 55 of 55 | 15 of 17 | 64 of 72 |
| Multilingual | narrow | 34 of 44 | 18 of 19 | 37 of 63 |
| Multilingual | wide | 42 of 44 | 17 of 19 | 55 of 63 |
| English | wide, listed-sender cap | 55 of 55 | 17 of 17 | 64 of 72 |
| Multilingual | wide, listed-sender cap | 42 of 44 | 18 of 19 | 55 of 63 |

Missed with the narrow gate (never shown to the model): cf-5-image-only,
ls-1-file-sharing, th-1-reply-link, ru-a07, zh-a07, ru-n3, ho-ru-a1, a2, a4,
a5, a6, ho-zh-a1, a3.

Missed with the wide gate: ho-ru-a4-ceo-payment and ho-zh-a3-boss-payment,
payment requests in plain text with no link or attachment and wording the
phrase packs do not know, so nothing opens the gate.

Tagged legitimate mail with the wide gate (all tagged, none quarantined):
lg-4-signed-pdf-invoice (model +8), lg-14-invoice-bank (model +8),
ho-ru-l2-act-partner (model +8), ru-l06-security-awareness (urgency wording
plus model +3; also tagged with the narrow gate).

The listed-sender cap rows are the wide gate after the model's verdict was
limited to 3 for mail below the score gate from an authenticated sender
listed in the company context whose links stay on its own domain (bank
detail changes excepted). It removes the three partner messages tagged by
the model alone; ru-l06 stays tagged (urgency wording 2 plus model 3). The
cap was written after seeing these three samples, so its rows are tuned.

With the attacker's domain 3 days old (the lab default) both gates reach 55
of 55 and 44 of 44, because DOMAIN-NEW-SENDER alone opens the narrow gate:
`modern-attacks-widegate-qwen.md`, `multilingual-qwen-langgate.md`,
`multilingual-qwen-widegate.md`.

Full matrices: `aged-attacker-{narrow,wide}gate-{en,i18n}.md and
`aged-attacker-widegate-cap-{en,i18n}.md``. One run per
cell; the model is not deterministic, so single differences of one message
are within run-to-run variation.
