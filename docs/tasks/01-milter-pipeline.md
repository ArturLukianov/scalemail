You are working on Scalemail, a mail filtering gateway written in Go for a
university course project. Read `docs/architecture.md` first: it is the
contract, and the paths marked frozen there must not be changed. If the
contract blocks you, stop and report what is missing instead of changing it.
Work only in the paths this task names. Finish with `make test` passing and a
short report: what you built, what you decided, what is left open.

# Task 1: milter front end, pipeline engine, scoring and policy

## Goal
Postfix hands every message to the gateway over the milter protocol; the
gateway runs the configured plugins and answers with a verdict.

## Build
- `internal/pipeline`: the engine exactly as "Pipeline rules" in the
  architecture document describes: phase order, `when` expressions
  (github.com/expr-lang/expr, compiled once at start-up so a bad expression
  fails start-up), per-plugin timeout, `on_error`, delta application, score
  clamping, `max_score`, `allow_blocking`, early stop, verdict. It returns a
  `core.Result` with one `core.PluginRun` per configured plugin, including
  skipped ones.
- `internal/milter`: the milter server. Check that github.com/d--j/go-milter
  is still maintained and fits; otherwise choose another library and say why.
  It collects the envelope (client address and reverse name, HELO, sender,
  recipients, TLS version and cipher, SASL login, queue ID from the milter
  macros) and the full message, runs the pipeline, and acts on the verdict as
  the table in the architecture document says.
- Message IDs: sortable and unique (ULID or UUIDv7).
- Wiring in `cmd/gateway/main.go`: start the milter listener from
  `listen.milter`, shut down gracefully, finish messages in progress.
- Until task 7 lands, use a `core.Recorder` that logs one structured line per
  message and a `core.QuarantineStore` that writes `<dir>/<id>.eml`; keep them
  small, they will be replaced.
- A built-in test plugin `debug-header` (in `internal/plugins/debug`): emits a
  finding with the score given in the header `X-Lab-Score` and, if
  `X-Lab-Action` is `reject` or `quarantine`, that action. It must refuse to
  load unless its setting `i_know_this_is_for_testing: true` is given. This is
  how the lab exercises every disposition before real analyzers exist.
- Lab: set `MILTER=inet:10.77.0.20:6785` in `lab/lab.env`, enable
  `debug-header` in `lab/gateway.yaml`, and extend `lab/smoke.sh` with one
  check per disposition, a check that client-supplied `X-Scalemail-*` headers
  are removed, and a check that mail is deferred (451) while the gateway is
  stopped.

## Acceptance
- Unit tests for the engine cover: order, `when`, timeout, both `on_error`
  modes, negative and oversized scores, `max_score`, blocking with and without
  `allow_blocking`, early stop, header annotations from a remote plugin being
  dropped.
- `make lab-up && make lab-smoke` passes.
- A 25 MB message passes through without the gateway holding more than a few
  copies of it in memory.

## Out of scope
Real analyzers, the database, the web UI.
