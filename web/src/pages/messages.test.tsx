vi.hoisted(() => {
  const NodeRequest = globalThis.Request
  globalThis.Request = class extends NodeRequest {
    constructor(input: RequestInfo | URL, init?: RequestInit) {
      super(typeof input === "string" && input.startsWith("/") ? new URL(input, "http://127.0.0.1:8080") : input, init)
    }
  }
})

import { render, screen } from "@testing-library/react"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createMemoryRouter, RouterProvider } from "react-router"

import type { MessageSummary } from "@/api/client"
import { ToastProvider } from "@/components/toast"
import { MessagesPage } from "@/pages/messages"

function msg(id: string, over: Partial<MessageSummary> = {}): MessageSummary {
  return {
    id,
    received_at: "2026-12-06T10:00:00Z",
    direction: "inbound",
    mail_from: "x@evil.test",
    rcpt_to: ["trap@scalemail.test"],
    subject: `Subject ${id}`,
    score: 25,
    disposition: "reject",
    state: "none",
    findings_count: 2,
    ...over,
  }
}

function setup(mode: "enforce" | "monitor", items: MessageSummary[], url = "/messages") {
  const queries: URLSearchParams[] = []
  globalThis.fetch = vi.fn(async (req: Request) => {
    const u = new URL(req.url)
    let body: unknown = { items: [] }
    if (u.pathname === "/api/auth/me") body = { name: "u", role: "operator", auth_mode: "local" }
    if (u.pathname === "/api/config") body = { mode, thresholds: { tag: 5, quarantine: 10, reject: 20 }, local_domains: [], plugins: [] }
    if (u.pathname === "/api/messages") {
      queries.push(u.searchParams)
      body = { items }
    }
    return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } })
  }) as typeof fetch
  const router = createMemoryRouter([{ path: "/messages", element: <MessagesPage /> }], { initialEntries: [url] })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <RouterProvider router={router} />
      </ToastProvider>
    </QueryClientProvider>
  )
  return { queries }
}

beforeAll(() => {
  Element.prototype.scrollIntoView = () => {}
})

describe("messages page in monitor mode", () => {
  it("shows the monitor badge, delivered marks on would-be blocks and trap badges", async () => {
    const { queries } = setup(
      "monitor",
      [msg("m1", { monitored: true, trap: true }), msg("m2", { monitored: true, disposition: "accept", score: 0 })],
      "/messages?trap=true"
    )
    await screen.findByText("Subject m1")
    expect(await screen.findByText("Monitor")).toBeInTheDocument()
    expect(screen.getAllByTitle("Monitor mode: this verdict was recorded, not carried out")).toHaveLength(1)
    expect(screen.getAllByText("Trap").length).toBeGreaterThanOrEqual(2) // the row badge and the facet
    expect(queries[0].get("trap")).toBe("true")
  })

  it("shows nothing of it in enforce mode", async () => {
    setup("enforce", [msg("m1")])
    await screen.findByText("Subject m1")
    expect(screen.queryByText("Monitor")).toBeNull()
    expect(screen.queryByTitle("Monitor mode: this verdict was recorded, not carried out")).toBeNull()
  })
})
