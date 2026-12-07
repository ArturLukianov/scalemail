vi.hoisted(() => {
  const NodeRequest = globalThis.Request
  globalThis.Request = class extends NodeRequest {
    constructor(input: RequestInfo | URL, init?: RequestInit) {
      super(typeof input === "string" && input.startsWith("/") ? new URL(input, "http://127.0.0.1:8080") : input, init)
    }
  }
})

import { render, screen, waitFor } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createMemoryRouter, RouterProvider } from "react-router"

import type { MessageSummary } from "@/api/client"
import { ToastProvider } from "@/components/toast"
import { QuarantinePage } from "@/pages/quarantine"

function msg(id: string, over: Partial<MessageSummary> = {}): MessageSummary {
  return {
    id,
    received_at: "2026-12-06T10:00:00Z",
    direction: "inbound",
    mail_from: "x@evil.test",
    header_from: "IT Support <x@evil.test>",
    rcpt_to: ["alice@corp.test"],
    subject: `Subject ${id}`,
    score: 12,
    disposition: "quarantine",
    state: "held",
    findings_count: 2,
    ...over,
  }
}

function setup(url = "/quarantine", items: MessageSummary[] = [msg("m1"), msg("m2")]) {
  const queries: URLSearchParams[] = []
  globalThis.fetch = vi.fn(async (req: Request) => {
    if (new URL(req.url).pathname === "/api/auth/me")
      return new Response(JSON.stringify({ name: "u", role: "operator", auth_mode: "local" }), { headers: { "Content-Type": "application/json" } })
    const u = new URL(req.url)
    let body: unknown = { items: [] }
    if (u.pathname.endsWith("/messages")) {
      queries.push(u.searchParams)
      body = { items: items.map((m) => ({ ...m, state: u.searchParams.get("state") ?? m.state })) }
    }
    return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } })
  }) as typeof fetch
  const router = createMemoryRouter([{ path: "/quarantine", element: <QuarantinePage /> }], { initialEntries: [url] })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <RouterProvider router={router} />
      </ToastProvider>
    </QueryClientProvider>
  )
  return { router, queries }
}

beforeAll(() => {
  Element.prototype.scrollIntoView = () => {}
})

describe("quarantine page", () => {
  it("lists held mail with the state badge only and shows the bulk bar on selection", async () => {
    const user = userEvent.setup()
    const { queries } = setup()
    await screen.findByText("Subject m1")
    expect(queries[0].get("state")).toBe("held")
    // Every row is a quarantine verdict: the badge says nothing, the state does.
    expect(screen.queryByText("quarantine")).toBeNull()
    expect(screen.getAllByText("held").length).toBeGreaterThanOrEqual(2)
    expect(screen.getByRole("columnheader", { name: "State" })).toBeInTheDocument()
    expect(screen.queryByText("selected")).toBeNull()
    expect(screen.queryByRole("button", { name: /Reset/ })).toBeNull()

    await user.click(screen.getAllByRole("checkbox", { name: "Select message" })[0])
    expect(screen.getByText("selected")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Release/ })).toBeEnabled()
  })

  it("keeps the verdict badge when rows differ", async () => {
    setup("/quarantine", [msg("m1"), msg("m2", { disposition: "reject" })])
    await screen.findByText("Subject m1")
    expect(screen.getByText("reject")).toBeInTheDocument()
    expect(screen.getByRole("columnheader", { name: "Verdict" })).toBeInTheDocument()
  })

  it("filters by state, direction, rule and score through the URL and resets", async () => {
    const user = userEvent.setup()
    const { router, queries } = setup("/quarantine?state=released&direction=outbound&rule=HEUR-URGENCY&min_score=10&q=invoice")
    await screen.findByText("Subject m1")
    const last = queries.at(-1)!
    expect(last.get("state")).toBe("released")
    expect(last.get("direction")).toBe("outbound")
    expect(last.get("rule")).toBe("HEUR-URGENCY")
    expect(last.get("min_score")).toBe("10")
    expect(last.get("q")).toBe("invoice")
    expect(screen.getByRole("textbox", { name: "Search" })).toHaveValue("invoice")
    // Released mail can still be deleted, not released again.
    await user.click(screen.getAllByRole("checkbox", { name: "Select message" })[0])
    expect(screen.getByRole("button", { name: /Release/ })).toBeDisabled()

    await user.click(screen.getByRole("button", { name: /Reset/ }))
    await waitFor(() => expect(router.state.location.search).toBe(""))
    await waitFor(() => expect(queries.at(-1)!.toString()).toBe("state=held&limit=50"))
    // The filter changed, so the selection is gone.
    expect(screen.queryByText("selected")).toBeNull()
  })

  it("has no selection for deleted mail", async () => {
    setup("/quarantine?state=deleted")
    await screen.findByText("Subject m1")
    expect(screen.queryByRole("checkbox", { name: "Select message" })).toBeNull()
  })
})
