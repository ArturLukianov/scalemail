You are working on Scalemail, a mail filtering gateway written in Go for a
university course project. Read `docs/architecture.md` first: it is the
contract, and the paths marked frozen there must not be changed. If the
contract blocks you, stop and report what is missing instead of changing it.
Work only in the paths this task names. Finish with `make test` passing and a
short report: what you built, what you decided, what is left open.

# Task 9: lab scenarios, corpus replay and measurements

## Goal
Produce the numbers and the demonstration for the course report: how well
each stage of the gateway detects, what it costs, and how it behaves when
things fail. Needs tasks 1 to 7.

## Build
- `lab/scenarios/`: one script per attack, each sending real SMTP through the
  lab and checking the outcome, with a short description usable as narration
  in the demo video. At least: exact-domain spoofing stopped by DMARC;
  look-alike domain with valid SPF; display-name spoofing of a colleague;
  credential phishing with a mismatched link; a link from an indicator feed;
  an executable with a double extension; a QR code leading to a URL; a
  business-e-mail-compromise text with no links at all (only the LLM can
  catch it); the same with a prompt injection asking for a benign verdict;
  TLS: a client refused on 587 without STARTTLS. And the failure modes: LLM
  backend down (mail still flows on the other stages), gateway down (mail
  deferred, delivered after restart).
- `cmd/replay`: sends a directory of `.eml` files through SMTP at a chosen
  rate and concurrency, with a label per file (ham, spam, phishing) taken
  from the directory name, tagging each message so results can be joined
  later. Envelope and client identity configurable so that authentication
  results are what the scenario intends.
- `eval/fetch.sh`: downloads public corpora into a git-ignored directory with
  checksums: SpamAssassin public corpus, the Nazario phishing corpus, and a
  ham source such as an Enron sample. Record source, date and licence.
  Authentication results cannot be reproduced for old mail, so the replay
  profile for corpora disables the `auth` plugin; say so in the output.
- `eval/run.sh` and a Go or Python analysis step: for each configuration
  (static stages only; with indicator feeds; with the LLM, local model; with
  the LLM, API) replay the same sample, read the results from the store, and
  write a table with true and false positives, precision, recall and
  false-positive rate at the tag and quarantine thresholds, per-stage
  contribution (which rule family caught what), latency percentiles per
  plugin and per message, LLM calls as a share of all mail, tokens and cost
  per 1,000 messages. Output CSV plus charts as SVG.
- A baseline: the same sample through SpamAssassin (or Rspamd) in a
  container with its stock rules and network tests off, for one comparison
  row. It is not part of the mail path.
- Every table states the commands, software versions, model names, sample
  sizes and the machine, as the assignment requires.

## Acceptance
- `make lab-scenarios` runs every scenario and prints pass or fail.
- `eval/run.sh --sample 200` completes on a laptop and writes the tables.
- The injection scenario shows the injected message scoring no lower than
  the same message without the injection.

## Out of scope
Tuning scores to the corpus beyond what the report can justify; deployment.
