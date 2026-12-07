You are working on Scalemail, a mail filtering gateway written in Go for a
university course project. Read `docs/architecture.md` first: it is the
contract, and the paths marked frozen there must not be changed. If the
contract blocks you, stop and report what is missing instead of changing it.
Work only in the paths this task names. Finish with `make test` passing and a
short report: what you built, what you decided, what is left open.

# Task 8: web UI

## Goal
A console for the person operating the gateway: what came in, why each
message got its verdict, what is in quarantine, what the plugins and the LLM
cost. It talks only to the API in `api/openapi.yaml`.

## Build
In `web/`: Vite, React, TypeScript, Tailwind, shadcn/ui, TanStack Query,
React Router. Package manager pnpm. Types generated from the OpenAPI file
(openapi-typescript), not written by hand.

Layout: the shadcn sidebar on the left, collapsible, with these pages.

- Overview: totals by disposition, messages over time, quarantine count,
  LLM calls and cost, pipeline latency, top rules.
- Messages: table with filters for disposition, direction, rule, minimum
  score and free text; cursor paging; a row opens the detail.
- Message detail: sender as the user would see it against the real envelope
  sender; the score against the thresholds; findings grouped by plugin with
  severity, score and evidence, in the manner of a ModSecurity audit log;
  the plugin timeline (ran, skipped and why, error, duration, cost);
  artifacts by type with raw and normalized values; headers; body text.
  Release and Delete for quarantined mail, each behind a confirmation.
- Quarantine: the messages list preset to held mail, with bulk release and
  delete.
- Rules: every rule with plugin, severity, description and how often it
  fired; a rule links to its messages.
- Plugins: order, phase, enabled, health, runs, errors, latency, cost.
- Feeds: indicator counts, last refresh, errors, matches.
- Policy: thresholds and plugin configuration, read-only.

Rules for the UI:
- Everything from a message is attacker-controlled. Render it as text only:
  no `dangerouslySetInnerHTML`, no HTML body preview, no remote images. URLs
  from messages are shown as text, never as links, and are defanged
  (`hxxps://evil[.]test`) with a copy button for the original.
- Light and dark theme. Charts with Recharts through the shadcn chart
  components. Dense tables, monospace for addresses, IDs and hashes.
- Empty, loading and error states for every view.
- Keyboard: `j`/`k` to move in the list, `Enter` to open, `Esc` to go back.

Build output goes to `web/dist` and is embedded in the gateway. Add a Node
build stage to `deploy/gateway/Dockerfile` and replace the placeholder page
of task 7. In development, `pnpm dev` proxies `/api` to the gateway on
127.0.0.1:8080; with `gateway -seed` (task 7) the UI can be built without
mail flowing. If task 7 has not landed, develop against a mock of the
specification and say so.

## Acceptance
- `pnpm build`, `pnpm lint` and type checking pass.
- Component tests for the message detail with a message whose subject,
  display name, file name and evidence contain HTML and script tags: they
  appear as text.
- Screenshots of each page in light and dark theme in the report.

## Out of scope
Login, editing the configuration, mobile layout below tablet width.
