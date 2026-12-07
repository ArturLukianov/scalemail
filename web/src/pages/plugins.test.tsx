vi.hoisted(() => {
  const NodeRequest = globalThis.Request
  globalThis.Request = class extends NodeRequest {
    constructor(input: RequestInfo | URL, init?: RequestInit) {
      super(typeof input === "string" && input.startsWith("/") ? new URL(input, "http://127.0.0.1:8080") : input, init)
    }
  }
})

import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createMemoryRouter, RouterProvider } from "react-router"

import { PluginsPage } from "@/pages/plugins"

const stats = {
  items: [
    {
      plugin: "heuristics",
      phase: "cheap",
      type: "builtin",
      enabled: true,
      version: "1.2.0",
      runs: 200,
      skipped: 3,
      errors: 4,
      findings: 31,
      score_total: 120,
      duration_ms_p50: 1.5,
      duration_ms_p95: 3.2,
      metrics_sum: {},
    },
    {
      plugin: "llm",
      phase: "expensive",
      type: "grpc",
      enabled: true,
      healthy: false,
      runs: 20,
      skipped: 180,
      errors: 0,
      findings: 2,
      score_total: 16,
      duration_ms_p50: 900,
      duration_ms_p95: 2400,
      metrics_sum: { tokens_in: 12000, tokens_out: 800, cost_usd: 0.012 },
    },
  ],
}

const policy = {
  thresholds: { tag: 5, quarantine: 10, reject: 20 },
  plugins: [
    { name: "heuristics", type: "builtin", phase: "cheap", enabled: true, timeout_ms: 2000, on_error: "skip", allow_blocking: false, max_score: 0 },
    { name: "llm", type: "grpc", phase: "expensive", enabled: true, timeout_ms: 20000, on_error: "skip", when: "score >= 3", allow_blocking: false, max_score: 10 },
  ],
}

const rules = {
  items: [
    { id: "HEUR-URGENCY", plugin: "heuristics", description: "Urgent wording", default_severity: "notice", count: 9 },
    { id: "HEUR-LOOKALIKE-DOMAIN", plugin: "heuristics", description: "Look-alike domain", default_severity: "error", count: 0 },
    { id: "LLM-PHISHING", plugin: "llm", count: 2 },
  ],
}

function setup(url: string) {
  globalThis.fetch = vi.fn(async (req: Request) => {
    const path = new URL(req.url).pathname
    const body = path.endsWith("/stats/plugins") ? stats : path.endsWith("/config") ? policy : path.endsWith("/rules") ? rules : {}
    return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } })
  }) as typeof fetch
  const router = createMemoryRouter(
    [
      { path: "/plugins", element: <PluginsPage /> },
      { path: "/rules", element: <p>rules page</p> },
    ],
    { initialEntries: [url] }
  )
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  )
  return router
}

beforeAll(() => {
  // jsdom has no layout.
  Element.prototype.scrollIntoView = () => {}
})

describe("plugins page", () => {
  it("has no activity/settings switch and opens a plugin in the side panel", async () => {
    const user = userEvent.setup()
    const router = setup("/plugins")
    await screen.findByText("heuristics")
    expect(screen.queryByRole("button", { name: "Settings" })).toBeNull()
    expect(screen.getByRole("columnheader", { name: "Tokens in/out" })).toBeInTheDocument()

    await user.click(screen.getByText("heuristics"))
    expect(router.state.location.search).toContain("plugin=heuristics")
    const panel = await screen.findByRole("complementary", { name: "Plugin" })
    const p = within(panel)
    expect(p.getByText("v1.2.0")).toBeInTheDocument()
    expect(p.getByText("2.00 s")).toBeInTheDocument() // timeout
    expect(p.getByText("2.0% of runs")).toBeInTheDocument()
    // Only this plugin's rules, most fired first, each linking to the Rules page.
    const links = await p.findAllByRole("link", { name: /HEUR-/ })
    expect(links.map((l) => l.textContent)).toEqual([expect.stringContaining("HEUR-URGENCY"), expect.stringContaining("HEUR-LOOKALIKE-DOMAIN")])
    expect(links[0]).toHaveAttribute("href", "/rules?rule=HEUR-URGENCY&since=24h")
    expect(p.queryByText("LLM-PHISHING")).toBeNull()
    expect(p.queryByText("Tokens in / out")).toBeNull()
  })

  it("shows settings, tokens and cost of a remote plugin and follows j/k", async () => {
    const user = userEvent.setup()
    const router = setup("/plugins?plugin=llm&since=7d")
    const panel = await screen.findByRole("complementary", { name: "Plugin" })
    const p = within(panel)
    expect(await p.findByText("score >= 3")).toBeInTheDocument()
    expect(p.getByText("failing")).toBeInTheDocument()
    expect(p.getByText("12,000 / 800")).toBeInTheDocument()
    expect(p.getByText("$0.01")).toBeInTheDocument()
    expect(await p.findByRole("link", { name: /LLM-PHISHING/ })).toHaveAttribute("href", "/rules?rule=LLM-PHISHING&since=7d")
    await user.keyboard("k")
    expect(router.state.location.search).toContain("plugin=heuristics")
    await user.keyboard("{Escape}")
    expect(router.state.location.search).not.toContain("plugin=")
  })
})
