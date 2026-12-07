vi.hoisted(() => {
  const NodeRequest = globalThis.Request
  globalThis.Request = class extends NodeRequest {
    constructor(input: RequestInfo | URL, init?: RequestInit) {
      super(typeof input === "string" && input.startsWith("/") ? new URL(input, "http://127.0.0.1:8080") : input, init)
    }
  }
})

import { render, screen, waitFor } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createMemoryRouter, RouterProvider } from "react-router"

import { ProblemsCard, TopCampaignsCard } from "@/components/overview-cards"

const hostile = '<img src=x onerror="window.__pwned=1"> dial tcp <b>refused</b>'

const problems = {
  plugins: [
    { plugin: "llm", runs: 20, errors: 3, last_error: hostile, last_seen: new Date().toISOString(), slow: true, p95_ms: 15000, timeout_ms: 20000, unhealthy: false },
  ],
  feeds: [{ name: "urlhaus", last_error: "HTTP 503" }],
}

const campaign = (id: string, got: number) => ({
  id,
  description: `sender${id}@evil.test sent 4 messages to 2 recipients; ${got} were delivered`,
  messages: 4,
  recipients: 2,
  first_seen: "2026-12-07T08:00:00Z",
  last_seen: "2026-12-07T10:00:00Z",
  counts: { rejected: 0, quarantined: 4 - got, tagged: 0, delivered: got },
  got_through: got,
  held: 0,
  senders: [`sender${id}@evil.test`],
  senders_total: 1,
  sender_domains: ["evil.test"],
  link_domains: [],
  link_domains_total: 0,
  techniques: ["qr_code"],
  lookalikes: [],
  rules: [],
  account_topics: [],
  subjects: [],
  grouped_by: ["sender"],
})

function setup(el: React.ReactNode, bodies: Record<string, unknown>) {
  globalThis.fetch = vi.fn(async (req: Request) => {
    const body = bodies[new URL(req.url).pathname] ?? {}
    return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } })
  }) as typeof fetch
  const router = createMemoryRouter([{ path: "/", element: <div data-testid="root">{el}</div> }])
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  )
}

describe("problems card", () => {
  it("lists each problem as one line linking to the plugin or feed, error text as text", async () => {
    setup(<ProblemsCard />, { "/api/stats/problems": problems })
    const llm = await screen.findByRole("link", { name: /llm/ })
    expect(llm).toHaveAttribute("href", "/plugins?plugin=llm&since=1h")
    expect(llm).toHaveTextContent("3 of 20 runs failed, p95 15.0 s of 20.0 s")
    expect(screen.getByText(hostile)).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /urlhaus/ })).toHaveAttribute("href", "/feeds")
    expect(screen.getByText("never loaded")).toBeInTheDocument()
    expect(document.querySelector("img, b")).toBeNull()
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined()
  })

  it("renders nothing when all is well", async () => {
    setup(<ProblemsCard />, { "/api/stats/problems": { plugins: [], feeds: [] } })
    await waitFor(() => expect(globalThis.fetch).toHaveBeenCalled())
    await new Promise((r) => setTimeout(r, 20))
    expect(screen.getByTestId("root")).toBeEmptyDOMElement()
  })
})

describe("top campaigns card", () => {
  it("shows at most three campaigns linking to the campaigns page", async () => {
    setup(<TopCampaignsCard win="7d" />, {
      "/api/campaigns": { items: [campaign("1", 2), campaign("2", 0), campaign("3", 0), campaign("4", 0)], scanned: 16, truncated: false },
    })
    const first = await screen.findByRole("link", { name: /sender1@evil.test/ })
    expect(first).toHaveAttribute("href", "/campaigns?campaign=1&since=7d")
    expect(first).toHaveTextContent("2/4")
    expect(screen.queryByText(/sender4@evil.test/)).toBeNull()
    expect(screen.getByRole("link", { name: /All campaigns/ })).toHaveAttribute("href", "/campaigns?since=7d")
  })

  it("renders nothing without campaigns", async () => {
    setup(<TopCampaignsCard win="24h" />, { "/api/campaigns": { items: [], scanned: 0, truncated: false } })
    await waitFor(() => expect(globalThis.fetch).toHaveBeenCalled())
    await new Promise((r) => setTimeout(r, 20))
    expect(screen.getByTestId("root")).toBeEmptyDOMElement()
  })
})
