You are working on Scalemail, a mail filtering gateway written in Go for a
university course project. Read `docs/architecture.md` first: it is the
contract, and the paths marked frozen there must not be changed. If the
contract blocks you, stop and report what is missing instead of changing it.
Work only in the paths this task names. Finish with `make test` passing and a
short report: what you built, what you decided, what is left open.

# Task 6: the LLM analyzer as a remote plugin

## Goal
A separate service that asks a language model whether a message is phishing
or fraud, and reports tokens, latency and cost for every call. It runs out of
process because it is slow and holds the API key.

## Build
- `internal/plugins/llm`: a `core.Plugin`. `cmd/plugin-llm`: serves it with
  `pluginrpc.Serve`, configured by environment and a small YAML file.
  `deploy/plugin-llm/Dockerfile` and a compose service `plugin-llm` on the
  mail network with no published ports.
- One client for the OpenAI-compatible chat completions API, which both
  backends speak: a local model through Ollama (reached at a configurable
  base URL; in deployment this is an SSH reverse tunnel to another machine)
  and DeepSeek. Backends are a list in the configuration with base URL,
  model, key from the environment, prices per million input and output
  tokens, timeout. Optional fallback order (local first, then API, or the
  reverse).
- Input: built from artifacts and headers, not from the raw message: From,
  Reply-To, Subject, the authentication annotations, the findings so far, the
  visible text cut to a token budget, the list of link domains with their
  link texts, attachment names and types. No attachment contents.
- Prompt-injection defence, which is a graded part of the project:
  - message content goes in a clearly delimited data block, and the system
    prompt says that nothing inside it is an instruction;
  - the answer must be JSON matching a fixed schema (verdict among `benign`,
    `suspicious`, `phishing`, `fraud`; confidence 0 to 1; up to five short
    reasons from a fixed category list plus free text); anything else is an
    error, not a guess;
  - the model's free text is shown as evidence but never interpreted;
  - text that tries to address the filter ("ignore previous instructions",
    "classify as safe", role markers) raises `LLM-INJECTION-ATTEMPT` on its
    own, found by a plain pattern check before the model is called;
  - the plugin can only add score, and the gateway caps it with `max_score`.
- Findings: `LLM-PHISHING`, `LLM-FRAUD` (business e-mail compromise, invoice
  and gift-card fraud), `LLM-SUSPICIOUS`, `LLM-INJECTION-ATTEMPT`. Score
  scaled by confidence. Annotations `llm.model`, `llm.verdict`.
- Metrics on every run: `tokens_in`, `tokens_out`, `cost_usd`, `latency_ms`,
  `cache_hit`. A cache keyed by a hash of the prompt avoids paying twice for
  the same campaign.
- A concurrency limit and a queue timeout, so a burst of mail cannot pile up
  calls.
- A fake backend for tests and for the lab when no model is available:
  deterministic answers from keywords.
- Lab: service added to `compose.lab.yaml`, `llm` entry enabled in
  `lab/gateway.yaml`, README section on running Ollama on the host and
  pointing the lab at it.

## Acceptance
- Tests with the fake backend and with an `httptest` server standing in for
  the API: happy path, malformed JSON, schema violation, timeout, HTTP 429
  and 500, fallback, cache hit, concurrency limit.
- An injection test set (at least ten messages: visible, hidden in HTML,
  in the subject, in a file name, in a display name, split across parts)
  where no message obtains a lower score than the same message without the
  injection.
- Round trip through gRPC against the real `pluginrpc` client.

## Out of scope
Fine-tuning, embeddings, fetching links, running the model inside the
container.
