# Work packages

Each file is a self-contained prompt for one agent session. Package 0 (the
skeleton, the contract and the lab) is done.

| # | File | Needs | Can run in parallel with |
|---|---|---|---|
| 1 | `01-milter-pipeline.md` | 0 | 2–7 |
| 2 | `02-extract-normalize.md` | 0 | 1, 3–7 |
| 3 | `03-auth-dkim.md` | 0; smoke checks need 1 | 1, 2, 4–7 |
| 4 | `04-heuristics.md` | 0; best after 2 | 1, 3, 5–7 |
| 5 | `05-ioc-feeds.md` | 0 | 1–4, 6, 7 |
| 6 | `06-llm-plugin.md` | 0 | 1–5, 7 |
| 7 | `07-store-api.md` | 0 | 1–6 |
| 8 | `08-frontend.md` | API of 7 | 9 |
| 9 | `09-lab-eval.md` | 1–7 | 8 |

Suggested order: 1 and 7 first (they make the rest testable end to end), then
2, 3, 5, 6 together, then 4, then 8 and 9. Deployment to the VPS comes after.

Parallel sessions should each work on their own branch (a git worktree per
task). Several tasks add a few lines to the same wiring files
(`cmd/gateway/main.go`, `lab/gateway.yaml`, `compose.lab.yaml`,
`lab/smoke.sh`); merge them one at a time and run `make test` and
`make lab-smoke` after each merge.
