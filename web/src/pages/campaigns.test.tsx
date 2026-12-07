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

import type { Campaign } from "@/api/client"
import { CampaignsPage } from "@/pages/campaigns"

const hostile = '<img src=x onerror="window.__pwned=1"> Reset <b>now</b>'

const base: Campaign = {
  id: "c1",
  // The console builds the sentence from the fields; this is what the server sends too.
  description: "it@c0rp.test and 1 other sender sent 7 messages to 4 recipients with a fake password reset in a QR code, imitating corp.test; 2 were delivered (1 tagged)",
  messages: 7,
  recipients: 4,
  first_seen: "2026-12-07T08:00:00Z",
  last_seen: "2026-12-07T10:00:00Z",
  counts: { rejected: 1, quarantined: 4, tagged: 1, delivered: 1 },
  got_through: 2,
  held: 3,
  senders: ["it@c0rp.test", '"><script>x</script>@evil.test'],
  senders_total: 2,
  sender_domains: ["c0rp.test"],
  link_domains: ["login.c0rp.test"],
  link_domains_total: 1,
  techniques: ["qr_code", "lookalike"],
  lookalikes: [{ domain: "c0rp.test", imitates: "corp.test" }],
  rules: [{ rule_id: "HEUR-QR-URL", count: 7 }],
  account_topics: ["reset"],
  subjects: [hostile],
  grouped_by: ["sender"],
}

const other: Campaign = {
  ...base,
  id: "c2",
  description: "billing@evil.test sent 3 messages to 1 recipient with a phone number to call; none got through",
  messages: 3,
  recipients: 1,
  counts: { rejected: 3, quarantined: 0, tagged: 0, delivered: 0 },
  got_through: 0,
  senders: ["billing@evil.test"],
  senders_total: 1,
  techniques: ["callback_phone"],
  account_topics: [],
  lookalikes: [],
  subjects: ["Your renewal"],
  rules: [{ rule_id: "HEUR-CALLBACK-PHONE", count: 3 }],
}

const detail = {
  ...base,
  message_list: [
    {
      id: "m9",
      received_at: "2026-12-07T10:00:00Z",
      direction: "inbound",
      mail_from: "it@c0rp.test",
      header_from: "IT <it@c0rp.test>",
      rcpt_to: ["alice@corp.test"],
      subject: hostile,
      size: 100,
      score: 12,
      disposition: "quarantine",
      state: "held",
      findings_count: 2,
    },
  ],
}

function setup(url: string) {
  const calls: string[] = []
  globalThis.fetch = vi.fn(async (req: Request) => {
    const u = new URL(req.url)
    calls.push(u.pathname + u.search)
    const body = u.pathname === "/api/campaigns" ? { items: [base, other], scanned: 10, truncated: false } : u.pathname === "/api/campaigns/c1" ? detail : {}
    return new Response(JSON.stringify(body), { status: 200, headers: { "Content-Type": "application/json" } })
  }) as typeof fetch
  const router = createMemoryRouter(
    [
      { path: "/campaigns", element: <CampaignsPage /> },
      { path: "*", element: <p>elsewhere</p> },
    ],
    { initialEntries: [url] }
  )
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <RouterProvider router={router} />
    </QueryClientProvider>
  )
  return { router, calls }
}

beforeAll(() => {
  Element.prototype.scrollIntoView = () => {}
})

describe("campaigns page", () => {
  it("lists campaigns and filters through the URL", async () => {
    const user = userEvent.setup()
    const { router, calls } = setup("/campaigns?since=7d")
    expect(await screen.findByText(base.description)).toBeInTheDocument()
    expect(screen.getByText(other.description)).toBeInTheDocument()
    expect(calls).toContain("/api/campaigns?since=7d")
    // The server's ranking is the default order.
    const rows = () => screen.getAllByRole("row").slice(1).map((r) => r.textContent ?? "")
    expect(rows()[0]).toContain(base.description)

    await user.click(screen.getByRole("button", { name: /Got through/ }))
    expect(router.state.location.search).toContain("got=1")
    expect(screen.queryByText(other.description)).toBeNull()
    expect(screen.getByText("1 of 2")).toBeInTheDocument()

    await user.click(screen.getByRole("button", { name: /Got through/ }))
    expect(screen.getByText(other.description)).toBeInTheDocument()

    await user.click(screen.getByRole("columnheader", { name: /Msgs/ }).querySelector("button")!)
    expect(router.state.location.search).toContain("sort=-messages")
  })

  it("restores filters from the URL", async () => {
    setup("/campaigns?technique=callback_phone")
    expect(await screen.findByText(other.description)).toBeInTheDocument()
    expect(screen.queryByText(base.description)).toBeNull()
  })

  it("searches subjects and senders", async () => {
    setup("/campaigns?q=renewal")
    expect(await screen.findByText(other.description)).toBeInTheDocument()
    expect(screen.queryByText(base.description)).toBeNull()
  })

  it("opens a campaign in the side panel with hostile text shown as text", async () => {
    const user = userEvent.setup()
    const { router } = setup("/campaigns")
    await user.click(await screen.findByText(base.description))
    expect(router.state.location.search).toContain("campaign=c1")
    const panel = await screen.findByRole("complementary", { name: "Campaign" })
    const p = within(panel)
    expect(p.getByRole("heading", { name: base.description })).toBeInTheDocument()
    expect(p.getByText("QR code")).toBeInTheDocument()
    expect(p.getByText("2 got through")).toBeInTheDocument()
    expect(p.getByText('"><script>x</script>@evil.test')).toBeInTheDocument()
    expect(panel.querySelector('[data-sender="it@c0rp.test"]')).not.toBeNull()
    expect(p.getAllByText(hostile).length).toBeGreaterThanOrEqual(1)
    expect(p.getByText("login[.]c0rp[.]test")).toBeInTheDocument()
    expect(p.getByRole("link", { name: /HEUR-QR-URL/ })).toHaveAttribute("href", "/rules?rule=HEUR-QR-URL&since=24h")
    const msg = await p.findByRole("link", { name: /alice@corp.test/ })
    expect(msg).toHaveAttribute("href", "/messages?id=m9")
    expect(document.querySelector("img, b, script")).toBeNull()
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined()
    // No link leaves the console.
    for (const a of panel.querySelectorAll("a")) expect(a.getAttribute("href")).toMatch(/^\//)
  })
})
