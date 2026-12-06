# Mailgate corpus measurements, run-20261206T135732Z-n200

## How the numbers were made

- Command: `eval/run.sh --sample 200 --seed 1 --configs static,feeds,llm-local,llm-local-all --model qwen3:8b --rate 0 --concurrency 4`, then `go run ./eval/analyze -dir ./eval/out/run-20261206T135732Z-n200`.
- Run: 2026-12-06T13:57:32Z to 2026-12-06T14:01:29Z, repository commit 6c66bd4.
- Machine: AMD Ryzen 9 7900X 12-Core Processor (24 threads), 30 GiB RAM, GPU NVIDIA GeForce RTX 4090, 24564 MiB, Linux 7.1.8-arch1-3.
- Software: Docker 29.7.2, Go go1.26.5-X:nodwarf5, Postfix 3.10.13, 2.4.1-4 (7d8c0e5759), SpamAssassin version 4.0.1.
- Local model: qwen3:8b 8.2B Q4_K_M, served by Ollama 0.40.11 on the host's GPU.
- Replay: -starttls -helo mail.evil.test -from replay@evil.test -to eval@corp.test, client 10.77.0.66; every message goes through Postfix and the milter like real inbound mail.
- Sample (eval/sample, stratified, fixed seed):
  - ham: 100 of 4150 (spamassassin/20030228_easy_ham/easy_ham 67, spamassassin/20030228_easy_ham_2/easy_ham_2 30, spamassassin/20030228_hard_ham/hard_ham 3)
  - spam: 50 of 1896 (spamassassin/20030228_spam/spam 15, spamassassin/20050311_spam_2/spam_2 35)
  - phishing: 50 of 1303 (nazario/phishing-2023.mbox 12, nazario/phishing-2024.mbox 19, nazario/phishing-2025.mbox 19)
- Corpora: SpamAssassin public corpus (ham: easy_ham, easy_ham_2, hard_ham; spam: spam, spam_2; 2002-2005) and the Nazario phishing corpus 2023-2025 (CC BY 4.0). See eval/SOURCES.
- **Corpus profile: the auth plugin (SPF, DKIM, DMARC) is disabled.** Old mail replayed from a lab address cannot authenticate as it once did; none of these numbers include the auth stage. The lab scenarios (make lab-scenarios) cover it.
- The IoC plugin uses only the lab's local list (two lab indicators): no public feed is fetched during corpus runs, so no corpus data leaves the machine. Its row therefore shows the cost of the stage, not the value of real feeds.
- Policy as in the lab (tag 5, quarantine 10, reject 20; protected domain corp.test); nothing tuned to the corpus.
- Containment check: every Postfix delivery between 2026-12-06T13:57:32Z and 2026-12-06T14:01:29Z went to dovecot[10.77.0.11]:24.

Configurations:

- `static`: extractors, normalizer, heuristics (no auth, no feeds, no LLM). 200 sent, 200 recorded, 0 missing.
- `feeds`: static + IoC plugin with the lab's local list. 200 sent, 200 recorded, 0 missing.
- `llm-local`: feeds + LLM (local model) for messages scoring 3 to 19, the lab policy. 200 sent, 200 recorded, 0 missing.
- `llm-local-all`: feeds + LLM (local model) for every message below 20: shows the model's own reach, not the deployed policy. 200 sent, 200 recorded, 0 missing.
- `spamassassin`: baseline, SpamAssassin version 4.0.1, stock rules of the Debian package, `spamd -L` in a container with `--network none` (no DNSBL, Razor, Pyzor, DCC, no Bayes), over the same files. Not part of the mail path.

## Detection

Positives are spam and phishing, negatives ham. A message counts as flagged at the tag threshold when its verdict is tag, quarantine or reject, and at the quarantine threshold when it is quarantine or reject.

| system | threshold | ham | spam | phishing | missing | tp | fp | fn | tn | precision | recall | fpr | recall_spam | recall_phishing |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| static | tag (score >= 5) | 100 | 50 | 50 | 0 | 7 | 0 | 93 | 100 | 1.000 | 0.070 | 0.000 | 0.100 | 0.040 |
| static | quarantine (score >= 10) | 100 | 50 | 50 | 0 | 0 | 0 | 100 | 100 |  | 0.000 | 0.000 | 0.000 | 0.000 |
| feeds | tag (score >= 5) | 100 | 50 | 50 | 0 | 7 | 0 | 93 | 100 | 1.000 | 0.070 | 0.000 | 0.100 | 0.040 |
| feeds | quarantine (score >= 10) | 100 | 50 | 50 | 0 | 0 | 0 | 100 | 100 |  | 0.000 | 0.000 | 0.000 | 0.000 |
| llm-local | tag (score >= 5) | 100 | 50 | 50 | 0 | 22 | 1 | 78 | 99 | 0.957 | 0.220 | 0.010 | 0.300 | 0.140 |
| llm-local | quarantine (score >= 10) | 100 | 50 | 50 | 0 | 16 | 0 | 84 | 100 | 1.000 | 0.160 | 0.000 | 0.220 | 0.100 |
| llm-local-all | tag (score >= 5) | 100 | 50 | 50 | 0 | 80 | 24 | 20 | 76 | 0.769 | 0.800 | 0.240 | 0.700 | 0.900 |
| llm-local-all | quarantine (score >= 10) | 100 | 50 | 50 | 0 | 31 | 0 | 69 | 100 | 1.000 | 0.310 | 0.000 | 0.340 | 0.280 |
| spamassassin | required_score 5.0 | 100 | 50 | 50 | 0 | 41 | 0 | 59 | 100 | 1.000 | 0.410 | 0.000 | 0.740 | 0.080 |

![detection](detection.svg)

## Contribution per stage

`fired_*`: messages of each label with at least one finding of the family. `decisive_tp`/`decisive_fp`: flagged spam or phishing / flagged ham that would have stayed below the tag threshold without that family's score.

| config | family | fired_ham | fired_spam | fired_phishing | decisive_tp | decisive_fp | flagged_tp | flagged_fp |
|---|---|---|---|---|---|---|---|---|
| static | EXTRACT | 1 | 3 | 1 | 0 | 0 | 7 | 0 |
| static | HEUR | 24 | 22 | 17 | 7 | 0 | 7 | 0 |
| feeds | EXTRACT | 1 | 3 | 1 | 0 | 0 | 7 | 0 |
| feeds | HEUR | 24 | 22 | 17 | 7 | 0 | 7 | 0 |
| llm-local | EXTRACT | 1 | 3 | 1 | 0 | 0 | 22 | 1 |
| llm-local | HEUR | 24 | 22 | 17 | 6 | 1 | 22 | 1 |
| llm-local | LLM | 1 | 15 | 7 | 15 | 1 | 22 | 1 |
| llm-local-all | EXTRACT | 1 | 3 | 1 | 0 | 0 | 80 | 24 |
| llm-local-all | HEUR | 24 | 22 | 17 | 8 | 19 | 80 | 24 |
| llm-local-all | LLM | 33 | 49 | 50 | 73 | 24 | 80 | 24 |

![stages](stages.svg)

Rules by label are in rules.csv; SpamAssassin rules by label in spamassassin-rules.csv.

## Latency

Per plugin: runs that were not skipped. Pipeline: the gateway's processing time per message. SMTP: from connect to the final answer, measured by replay, 4 parallel connections.

| config | scope | n | p50_ms | p95_ms | p99_ms | max_ms | mean_ms |
|---|---|---|---|---|---|---|---|
| static | plugin mime | 200 | 0.11 | 0.68 | 1.50 | 1.57 | 0.21 |
| static | plugin urls | 200 | 0.14 | 0.82 | 1.61 | 2.67 | 0.25 |
| static | plugin qr | 200 | 0.02 | 0.59 | 12.18 | 19.49 | 0.38 |
| static | plugin idn | 200 | 0.02 | 0.06 | 0.15 | 0.17 | 0.03 |
| static | plugin heuristics | 200 | 0.07 | 0.23 | 0.55 | 0.90 | 0.10 |
| static | message: pipeline | 200 | 0.41 | 3.15 | 14.53 | 21.04 | 0.97 |
| static | message: SMTP end to end | 200 | 90.60 | 95.60 | 107.30 | 113.50 | 91.36 |
| feeds | plugin mime | 200 | 0.12 | 0.70 | 1.19 | 1.57 | 0.21 |
| feeds | plugin urls | 200 | 0.14 | 0.91 | 1.54 | 3.14 | 0.26 |
| feeds | plugin qr | 200 | 0.02 | 0.78 | 12.16 | 19.43 | 0.39 |
| feeds | plugin idn | 200 | 0.02 | 0.07 | 0.18 | 0.24 | 0.03 |
| feeds | plugin heuristics | 200 | 0.07 | 0.30 | 0.60 | 0.92 | 0.10 |
| feeds | plugin ioc | 200 | 0.02 | 0.06 | 0.14 | 0.18 | 0.03 |
| feeds | message: pipeline | 200 | 0.43 | 3.05 | 15.08 | 21.14 | 1.03 |
| feeds | message: SMTP end to end | 200 | 91.30 | 99.00 | 107.40 | 112.20 | 92.21 |
| llm-local | plugin mime | 200 | 0.13 | 0.62 | 1.34 | 2.20 | 0.23 |
| llm-local | plugin urls | 200 | 0.14 | 1.11 | 1.51 | 2.76 | 0.26 |
| llm-local | plugin qr | 200 | 0.02 | 0.75 | 14.67 | 20.32 | 0.43 |
| llm-local | plugin idn | 200 | 0.03 | 0.08 | 0.14 | 0.21 | 0.03 |
| llm-local | plugin heuristics | 200 | 0.08 | 0.33 | 0.63 | 0.89 | 0.11 |
| llm-local | plugin ioc | 200 | 0.02 | 0.07 | 0.14 | 0.18 | 0.03 |
| llm-local | plugin llm | 23 | 3228.14 | 3969.07 | 4023.86 | 4023.86 | 3002.59 |
| llm-local | message: pipeline | 200 | 0.52 | 3271.45 | 3918.16 | 4024.71 | 346.40 |
| llm-local | message: SMTP end to end | 200 | 91.40 | 3369.40 | 4009.70 | 4122.80 | 437.80 |
| llm-local-all | plugin mime | 200 | 0.15 | 0.79 | 1.64 | 2.50 | 0.27 |
| llm-local-all | plugin urls | 200 | 0.15 | 0.88 | 1.95 | 3.02 | 0.28 |
| llm-local-all | plugin qr | 200 | 0.03 | 0.74 | 12.36 | 20.05 | 0.41 |
| llm-local-all | plugin idn | 200 | 0.03 | 0.06 | 0.21 | 0.51 | 0.04 |
| llm-local-all | plugin heuristics | 200 | 0.09 | 0.30 | 0.76 | 0.90 | 0.12 |
| llm-local-all | plugin ioc | 200 | 0.03 | 0.07 | 0.23 | 0.32 | 0.04 |
| llm-local-all | plugin llm | 200 | 2983.84 | 4376.37 | 5912.01 | 5969.09 | 3079.31 |
| llm-local-all | message: pipeline | 200 | 2999.66 | 4376.73 | 5912.77 | 5969.48 | 3080.47 |
| llm-local-all | message: SMTP end to end | 200 | 3093.00 | 4469.30 | 6006.20 | 6060.80 | 3180.09 |
| spamassassin | message: spamc round trip | 200 | 35.00 | 98.00 | 340.00 | 412.00 | 47.18 |

![latency](latency.svg)

## LLM usage and cost

`call_share`: LLM calls as a share of all mail. Cost is computed by the plugin from the configured prices (local model: 0). Tokens as reported by the backend. Latency is measured with 4 messages in flight, so it includes any waiting for the model server, which may serve requests one after another.

| config | model | messages | llm_calls | call_share | errors | cache_hits | tokens_in | tokens_out | cost_usd | tokens_in_per_1000_msgs | tokens_out_per_1000_msgs | cost_usd_per_1000_msgs | llm_latency_p50_ms | llm_latency_p95_ms |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| llm-local | qwen3:8b | 200 | 23 | 0.115 | 0 | 0 | 27549 | 2229 | 0.000000 | 137745.0000 | 11145.0000 | 0.0000 | 3226 | 3966 |
| llm-local-all | qwen3:8b | 200 | 200 | 1.000 | 0 | 0 | 246704 | 15372 | 0.000000 | 1233520.0000 | 76860.0000 | 0.0000 | 2981 | 4374 |

