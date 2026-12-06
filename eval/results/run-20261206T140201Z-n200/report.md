# Mailgate corpus measurements, run-20261206T140201Z-n200

## How the numbers were made

- Command: `eval/run.sh --sample 200 --seed 1 --configs llm-local,llm-local-all --model qwen3:14b --rate 0 --concurrency 4`, then `go run ./eval/analyze -dir ./eval/out/run-20261206T140201Z-n200`.
- Run: 2026-12-06T14:02:01Z to 2026-12-06T14:09:13Z, repository commit d79689f.
- Machine: AMD Ryzen 9 7900X 12-Core Processor (24 threads), 30 GiB RAM, GPU NVIDIA GeForce RTX 4090, 24564 MiB, Linux 7.1.8-arch1-3.
- Software: Docker 29.7.2, Go go1.26.5-X:nodwarf5, Postfix 3.10.13, 2.4.1-4 (7d8c0e5759), SpamAssassin version 4.0.1.
- Local model: qwen3:14b 14.8B Q4_K_M, served by Ollama 0.40.11 on the host's GPU.
- Replay: -starttls -helo mail.evil.test -from replay@evil.test -to eval@corp.test, client 10.77.0.66; every message goes through Postfix and the milter like real inbound mail.
- Sample (eval/sample, stratified, fixed seed):
  - ham: 100 of 4150 (spamassassin/20030228_easy_ham/easy_ham 67, spamassassin/20030228_easy_ham_2/easy_ham_2 30, spamassassin/20030228_hard_ham/hard_ham 3)
  - spam: 50 of 1896 (spamassassin/20030228_spam/spam 15, spamassassin/20050311_spam_2/spam_2 35)
  - phishing: 50 of 1303 (nazario/phishing-2023.mbox 12, nazario/phishing-2024.mbox 19, nazario/phishing-2025.mbox 19)
- Corpora: SpamAssassin public corpus (ham: easy_ham, easy_ham_2, hard_ham; spam: spam, spam_2; 2002-2005) and the Nazario phishing corpus 2023-2025 (CC BY 4.0). See eval/SOURCES.
- **Corpus profile: the auth plugin (SPF, DKIM, DMARC) is disabled.** Old mail replayed from a lab address cannot authenticate as it once did; none of these numbers include the auth stage. The lab scenarios (make lab-scenarios) cover it.
- The IoC plugin uses only the lab's local list (two lab indicators): no public feed is fetched during corpus runs, so no corpus data leaves the machine. Its row therefore shows the cost of the stage, not the value of real feeds.
- Policy as in the lab (tag 5, quarantine 10, reject 20; protected domain corp.test); nothing tuned to the corpus.
- Containment check: every Postfix delivery between 2026-12-06T14:02:01Z and 2026-12-06T14:09:13Z went to dovecot[10.77.0.11]:24.

Configurations:

- `llm-local`: feeds + LLM (local model) for messages scoring 3 to 19, the lab policy. 200 sent, 200 recorded, 0 missing.
- `llm-local-all`: feeds + LLM (local model) for every message below 20: shows the model's own reach, not the deployed policy. 200 sent, 200 recorded, 0 missing.

## Detection

Positives are spam and phishing, negatives ham. A message counts as flagged at the tag threshold when its verdict is tag, quarantine or reject, and at the quarantine threshold when it is quarantine or reject.

| system | threshold | ham | spam | phishing | missing | tp | fp | fn | tn | precision | recall | fpr | recall_spam | recall_phishing |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| llm-local | tag (score >= 5) | 100 | 50 | 50 | 0 | 22 | 0 | 78 | 100 | 1.000 | 0.220 | 0.000 | 0.300 | 0.140 |
| llm-local | quarantine (score >= 10) | 100 | 50 | 50 | 0 | 20 | 0 | 80 | 100 | 1.000 | 0.200 | 0.000 | 0.300 | 0.100 |
| llm-local-all | tag (score >= 5) | 100 | 50 | 50 | 0 | 88 | 1 | 12 | 99 | 0.989 | 0.880 | 0.010 | 0.860 | 0.900 |
| llm-local-all | quarantine (score >= 10) | 100 | 50 | 50 | 0 | 26 | 0 | 74 | 100 | 1.000 | 0.260 | 0.000 | 0.360 | 0.160 |

![detection](detection.svg)

## Contribution per stage

`fired_*`: messages of each label with at least one finding of the family. `decisive_tp`/`decisive_fp`: flagged spam or phishing / flagged ham that would have stayed below the tag threshold without that family's score.

| config | family | fired_ham | fired_spam | fired_phishing | decisive_tp | decisive_fp | flagged_tp | flagged_fp |
|---|---|---|---|---|---|---|---|---|
| llm-local | EXTRACT | 1 | 3 | 1 | 0 | 0 | 22 | 0 |
| llm-local | HEUR | 24 | 22 | 17 | 2 | 0 | 22 | 0 |
| llm-local | LLM | 0 | 15 | 7 | 15 | 0 | 22 | 0 |
| llm-local-all | EXTRACT | 1 | 3 | 1 | 0 | 0 | 88 | 1 |
| llm-local-all | HEUR | 24 | 22 | 17 | 2 | 0 | 88 | 1 |
| llm-local-all | LLM | 13 | 49 | 49 | 81 | 1 | 88 | 1 |

![stages](stages.svg)

Rules by label are in rules.csv; SpamAssassin rules by label in spamassassin-rules.csv.

## Latency

Per plugin: runs that were not skipped. Pipeline: the gateway's processing time per message. SMTP: from connect to the final answer, measured by replay, 4 parallel connections.

| config | scope | n | p50_ms | p95_ms | p99_ms | max_ms | mean_ms |
|---|---|---|---|---|---|---|---|
| llm-local | plugin mime | 200 | 0.13 | 0.65 | 1.34 | 1.77 | 0.23 |
| llm-local | plugin urls | 200 | 0.14 | 0.88 | 1.76 | 4.04 | 0.27 |
| llm-local | plugin qr | 200 | 0.02 | 0.74 | 13.87 | 20.49 | 0.44 |
| llm-local | plugin idn | 200 | 0.03 | 0.06 | 0.13 | 0.17 | 0.03 |
| llm-local | plugin heuristics | 200 | 0.08 | 0.25 | 0.66 | 1.49 | 0.11 |
| llm-local | plugin ioc | 200 | 0.02 | 0.06 | 0.15 | 0.20 | 0.03 |
| llm-local | plugin llm | 23 | 7366.64 | 7821.93 | 7844.51 | 7844.51 | 6460.79 |
| llm-local | message: pipeline | 200 | 0.51 | 7506.17 | 7802.32 | 7845.22 | 744.11 |
| llm-local | message: SMTP end to end | 200 | 91.80 | 7603.80 | 7899.30 | 7940.90 | 840.90 |
| llm-local-all | plugin mime | 200 | 0.15 | 0.74 | 1.25 | 1.66 | 0.25 |
| llm-local-all | plugin urls | 200 | 0.16 | 1.09 | 1.59 | 2.89 | 0.28 |
| llm-local-all | plugin qr | 200 | 0.03 | 0.63 | 12.21 | 20.85 | 0.40 |
| llm-local-all | plugin idn | 200 | 0.03 | 0.08 | 0.16 | 0.29 | 0.04 |
| llm-local-all | plugin heuristics | 200 | 0.09 | 0.26 | 0.60 | 0.90 | 0.12 |
| llm-local-all | plugin ioc | 200 | 0.03 | 0.07 | 0.13 | 0.19 | 0.03 |
| llm-local-all | plugin llm | 200 | 6894.45 | 8640.01 | 9051.02 | 9212.16 | 6634.88 |
| llm-local-all | message: pipeline | 200 | 6894.82 | 8640.43 | 9051.65 | 9212.59 | 6636.00 |
| llm-local-all | message: SMTP end to end | 200 | 6984.70 | 8809.40 | 9279.70 | 11257.20 | 6754.44 |

![latency](latency.svg)

## LLM usage and cost

`call_share`: LLM calls as a share of all mail. Cost is computed by the plugin from the configured prices (local model: 0). Tokens as reported by the backend. Latency is measured with 4 messages in flight, so it includes any waiting for the model server, which may serve requests one after another.

| config | model | messages | llm_calls | call_share | errors | cache_hits | tokens_in | tokens_out | cost_usd | tokens_in_per_1000_msgs | tokens_out_per_1000_msgs | cost_usd_per_1000_msgs | llm_latency_p50_ms | llm_latency_p95_ms |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| llm-local | qwen3:14b | 200 | 23 | 0.115 | 0 | 0 | 27569 | 3136 | 0.000000 | 137845.0000 | 15680.0000 | 0.0000 | 7361 | 7819 |
| llm-local-all | qwen3:14b | 200 | 200 | 1.000 | 0 | 0 | 246780 | 22876 | 0.000000 | 1233900.0000 | 114380.0000 | 0.0000 | 6892 | 8637 |

