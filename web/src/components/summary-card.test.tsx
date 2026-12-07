vi.hoisted(() => {
  const NodeRequest = globalThis.Request
  globalThis.Request = class extends NodeRequest {
    constructor(input: RequestInfo | URL, init?: RequestInit) {
      super(typeof input === "string" && input.startsWith("/") ? new URL(input, "http://127.0.0.1:8080") : input, init)
    }
  }
})

import { render, screen } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createMemoryRouter, RouterProvider } from "react-router"

import type { Schemas } from "@/api/client"
import { SummaryCard } from "@/components/summary-card"

const digest: Schemas["Summary"] = {
  window: "24h",
  from: "2026-12-06T10:00:00Z",
  to: "2026-12-07T10:00:00Z",
  total: 50,
  previous_total: 40,
  by_disposition: { accept: 30, quarantine: 9, reject: 11 },
  previous_by_disposition: { accept: 30, quarantine: 5, reject: 5 },
  held: 7,
  top_rules: [
    { rule_id: "AUTH-DKIM-INVALID", count: 13, previous: 7 },
    { rule_id: "HEUR-URGENCY", count: 5, previous: 0 },
  ],
  new_rules: [{ rule_id: "HEUR-URGENCY", count: 5, previous: 0 }],
  sender_domains: [{ domain: "evil.test", count: 4 }],
  plugins: [{ plugin: "llm", runs: 20, errors: 3, p95_ms: 900, timeout_ms: 20000, slow: false }],
  feeds_failing: ["urlhaus"],
  hash: "h1",
  rewrite_available: true,
}

const hostile = '<img src=x onerror="window.__pwned=1"> All quiet. <b>bold</b>'

function setup(d: Schemas["Summary"], rewrite: () => Response) {
  const calls: Request[] = []
  globalThis.fetch = vi.fn(async (req: Request) => {
    if (new URL(req.url).pathname === "/api/auth/me")
      return new Response(JSON.stringify({ name: "u", role: "operator", auth_mode: "local" }), { headers: { "Content-Type": "application/json" } })
    calls.push(req)
    if (new URL(req.url).pathname.endsWith("/rewrite")) return rewrite()
    return new Response(JSON.stringify(d), { status: 200, headers: { "Content-Type": "application/json" } })
  }) as typeof fetch
  const router = createMemoryRouter([{ path: "/", element: <SummaryCard win="24h" /> }])
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  )
  return calls
}

const json = (v: unknown, status = 200) =>
  new Response(JSON.stringify(v), { status, headers: { "Content-Type": "application/json" } })

describe("summary card", () => {
  it("renders the digest as lines that link to the filtered views", async () => {
    setup(digest, () => json({}))
    const msgs = await screen.findByRole("link", { name: "50 messages" })
    expect(msgs).toHaveAttribute("href", "/messages")
    expect(screen.getByText("up 25%")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "9 quarantined" })).toHaveAttribute("href", "/messages?disposition=quarantine")
    expect(screen.getByRole("link", { name: "7 messages" })).toHaveAttribute("href", "/quarantine")
    expect(screen.getByRole("link", { name: "AUTH-DKIM-INVALID" })).toHaveAttribute("href", "/rules?rule=AUTH-DKIM-INVALID&since=24h")
    expect(screen.getByRole("link", { name: /llm 3 errors in 20 runs/ })).toHaveAttribute("href", "/plugins?plugin=llm&since=24h")
    expect(screen.getByRole("link", { name: /feed urlhaus failing/ })).toHaveAttribute("href", "/feeds")
    expect(screen.getByRole("link", { name: "evil.test" })).toHaveAttribute("href", "/messages?q=%40evil.test")
    expect(screen.getAllByRole("listitem").length).toBeLessThanOrEqual(6)
    expect(screen.getAllByRole("listitem").length).toBeGreaterThanOrEqual(3)
  })

  it("has no model action when none is configured", async () => {
    setup({ ...digest, rewrite_available: false }, () => json({}))
    await screen.findByRole("link", { name: "50 messages" })
    expect(screen.queryByRole("button", { name: /Write up/ })).toBeNull()
  })

  it("shows the model's wording as text, labelled, with the lines still there", async () => {
    const user = userEvent.setup()
    const calls = setup(digest, () =>
      json({ text: hostile, model: "qwen3", hash: "h1", generated_at: new Date().toISOString(), cached: false })
    )
    await user.click(await screen.findByRole("button", { name: /Write up/ }))
    expect(await screen.findByText(hostile)).toBeInTheDocument()
    expect(document.querySelector("img, b")).toBeNull()
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined()
    expect(screen.getByText(/Written by the model/)).toBeInTheDocument()
    expect(screen.getByText("qwen3")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "50 messages" })).toBeInTheDocument()
    const post = calls.find((c) => c.method === "POST")!
    expect(new URL(post.url).search).toBe("?since=24h")
    expect(post.headers.get("X-Requested-With")).toBeTruthy()
  })

  it("reports a model failure without hiding the digest", async () => {
    const user = userEvent.setup()
    setup(digest, () => json({ error: "the model did not give a usable answer" }, 502))
    await user.click(await screen.findByRole("button", { name: /Write up/ }))
    expect(await screen.findByRole("alert")).toHaveTextContent("the model did not give a usable answer")
    expect(screen.getByRole("link", { name: "50 messages" })).toBeInTheDocument()
  })
})
