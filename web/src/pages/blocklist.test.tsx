vi.hoisted(() => {
  const NodeRequest = globalThis.Request
  globalThis.Request = class extends NodeRequest {
    constructor(input: RequestInfo | URL, init?: RequestInit) {
      super(typeof input === "string" && input.startsWith("/") ? new URL(input, "http://127.0.0.1:8080") : input, init)
    }
  }
})

import { render, screen, waitFor, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { createMemoryRouter, RouterProvider } from "react-router"

import type { BlocklistEntry, Role } from "@/api/client"
import { ToastProvider } from "@/components/toast"
import { BlocklistPage } from "@/pages/blocklist"

function entry(id: number, over: Partial<BlocklistEntry> = {}): BlocklistEntry {
  return {
    id,
    kind: "domain",
    value: `evil${id}.test`,
    display: `evil${id}.test`,
    action: "reject",
    note: "",
    source: "console",
    expired: false,
    created_by: "op",
    created_at: "2026-12-06T10:00:00Z",
    updated_at: "2026-12-06T10:00:00Z",
    hits: 0,
    ...over,
  }
}

interface Sent {
  method: string
  path: string
  query: URLSearchParams
  body?: Record<string, unknown>
}

type Handler = (r: Sent) => { status?: number; body?: unknown } | undefined

function json(body: unknown, status = 200) {
  return new Response(status === 204 ? null : JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } })
}

function setup({ role = "operator" as Role, url = "/policy/blocklist", items = [entry(1), entry(2, { kind: "address", value: "bad@x.test", display: "bad@x.test", action: "quarantine", note: "wave 2", hits: 7 }), entry(3, { source: "config", created_by: "(config)" })], handler }: { role?: Role; url?: string; items?: BlocklistEntry[]; handler?: Handler } = {}) {
  const sent: Sent[] = []
  globalThis.fetch = vi.fn(async (req: Request) => {
    const u = new URL(req.url)
    const path = u.pathname.replace(/^\/api/, "")
    const text = req.method === "GET" ? "" : await req.text()
    const s: Sent = { method: req.method, path, query: u.searchParams, body: text ? JSON.parse(text) : undefined }
    sent.push(s)
    const h = handler?.(s)
    if (h) return json(h.body ?? {}, h.status ?? 200)
    if (path === "/auth/me") return json({ name: "u", role, auth_mode: "local" })
    if (path === "/blocklist") return json({ items, total: items.length, max_entries: 10000 })
    const m = /^\/blocklist\/(\d+)$/.exec(path)
    if (m && req.method === "GET") return json(items.find((e) => e.id === Number(m[1])) ?? entry(Number(m[1])))
    if (path === "/messages") return json({ items: [] })
    return json({})
  }) as typeof fetch
  const router = createMemoryRouter([{ path: "/policy/blocklist", element: <BlocklistPage /> }], { initialEntries: [url] })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <RouterProvider router={router} />
      </ToastProvider>
    </QueryClientProvider>
  )
  return { sent, router }
}

describe("blocklist page", () => {
  it("lists entries with kind, action, source and hits", async () => {
    setup()
    expect(await screen.findByText("evil1.test")).toBeInTheDocument()
    const row = screen.getByText("bad@x.test").closest("tr")!
    expect(within(row).getByText("quarantine")).toBeInTheDocument()
    expect(within(row).getByText("wave 2")).toBeInTheDocument()
    expect(within(row).getByText("7")).toBeInTheDocument()
    expect(within(row).getByLabelText("address")).toBeInTheDocument()
    const cfg = screen.getByText("evil3.test").closest("tr")!
    expect(within(cfg).getByText("config")).toBeInTheDocument()
    expect(screen.getByText("3 entries")).toBeInTheDocument()
  })

  it("sends search and filters to the server", async () => {
    const { sent } = setup({ url: "/policy/blocklist?q=evil&kind=domain&action=reject&state=expired&source=config" })
    await screen.findByText("evil1.test")
    const q = sent.find((s) => s.path === "/blocklist")!.query
    expect(q.get("q")).toBe("evil")
    expect(q.get("kind")).toBe("domain")
    expect(q.get("action")).toBe("reject")
    expect(q.get("state")).toBe("expired")
    expect(q.get("source")).toBe("config")
  })

  it("is read-only for observers", async () => {
    setup({ role: "observer", url: "/policy/blocklist?id=1" })
    await screen.findAllByText("evil1.test")
    expect(screen.queryByRole("button", { name: /Add/ })).toBeNull()
    expect(await screen.findByText("Added by")).toBeInTheDocument()
    expect(screen.queryByRole("button", { name: /Delete/ })).toBeNull()
    expect(screen.queryByRole("button", { name: /Save/ })).toBeNull()
  })

  it("adds one value", async () => {
    const user = userEvent.setup()
    const { sent } = setup({ handler: (s) => (s.method === "POST" ? { status: 201, body: entry(9, { value: "bad@evil.test", display: "bad@evil.test", kind: "address" }) } : undefined) })
    await user.click(await screen.findByRole("button", { name: /Add/ }))
    await user.type(screen.getByLabelText("Address or domain"), "Bad@Evil.test")
    await user.click(screen.getByRole("button", { name: /Quarantine/ }))
    await user.type(screen.getByLabelText("Note"), "invoice fraud")
    await user.click(screen.getByRole("button", { name: "Block" }))
    await waitFor(() => expect(sent.some((s) => s.method === "POST")).toBe(true))
    const post = sent.find((s) => s.method === "POST")!
    expect(post.path).toBe("/blocklist")
    expect(post.body).toMatchObject({ value: "Bad@Evil.test", action: "quarantine", note: "invoice fraud" })
    expect(post.body?.force).toBeUndefined()
    expect(await screen.findByText("bad@evil.test added to the blocklist.")).toBeInTheDocument()
  })

  it("lets an administrator force a partner domain after the warning", async () => {
    const user = userEvent.setup()
    let n = 0
    const { sent } = setup({
      role: "admin",
      handler: (s) => {
        if (s.method !== "POST") return undefined
        n++
        return n === 1
          ? { status: 409, body: { error: "partner.test touches the domain partner.test of the partner P; blocking it is almost always a mistake", needs_force: true } }
          : { status: 201, body: entry(10, { value: "partner.test", display: "partner.test" }) }
      },
    })
    await user.click(await screen.findByRole("button", { name: /Add/ }))
    await user.type(screen.getByLabelText("Address or domain"), "partner.test")
    await user.click(screen.getByRole("button", { name: "Block" }))
    expect(await screen.findByText(/almost always a mistake/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: "Block" })).toBeDisabled()
    await user.click(screen.getByRole("checkbox"))
    await user.click(screen.getByRole("button", { name: "Block" }))
    await waitFor(() => expect(sent.filter((s) => s.method === "POST")).toHaveLength(2))
    expect(sent.filter((s) => s.method === "POST")[1].body?.force).toBe(true)
  })

  it("tells an operator that only an administrator can force", async () => {
    const user = userEvent.setup()
    setup({ handler: (s) => (s.method === "POST" ? { status: 409, body: { error: "partner.test touches a partner domain", needs_force: true } } : undefined) })
    await user.click(await screen.findByRole("button", { name: /Add/ }))
    await user.type(screen.getByLabelText("Address or domain"), "partner.test")
    await user.click(screen.getByRole("button", { name: "Block" }))
    expect(await screen.findByText(/Only an administrator can block it/)).toBeInTheDocument()
    expect(screen.queryByRole("checkbox")).toBeNull()
  })

  it("adds a pasted list and keeps the skipped values", async () => {
    const user = userEvent.setup()
    const { sent } = setup({
      handler: (s) =>
        s.path === "/blocklist/bulk" ? { body: { added: [entry(11)], skipped: [{ value: "co.uk", error: "\"co.uk\" is a public suffix" }] } } : undefined,
    })
    await user.click(await screen.findByRole("button", { name: /Add/ }))
    await user.click(screen.getByRole("button", { name: /List/ }))
    await user.type(screen.getByLabelText("Addresses and domains, one per line"), "evil11.test{enter}co.uk")
    await user.click(screen.getByRole("button", { name: "Add all" }))
    await waitFor(() => expect(sent.some((s) => s.path === "/blocklist/bulk")).toBe(true))
    expect(sent.find((s) => s.path === "/blocklist/bulk")!.body).toMatchObject({ text: "evil11.test\nco.uk", action: "reject" })
    expect(await screen.findByLabelText("Skipped")).toHaveTextContent("co.uk")
    expect(screen.getByLabelText("Addresses and domains, one per line")).toHaveValue("co.uk")
  })

  it("edits and deletes an entry from the side panel", async () => {
    const user = userEvent.setup()
    const { sent, router } = setup({ url: "/policy/blocklist?id=1", handler: (s) => (s.method === "PATCH" ? { body: entry(1, { action: "quarantine" }) } : s.method === "DELETE" ? { status: 204 } : undefined) })
    const panel = await screen.findByRole("complementary", { name: "Blocklist entry" })
    await within(panel).findByText("Added by")
    await user.click(within(panel).getByRole("button", { name: /Quarantine/ }))
    await user.selectOptions(within(panel).getByLabelText("Expires"), "7")
    await user.click(within(panel).getByRole("button", { name: /Save/ }))
    await waitFor(() => expect(sent.some((s) => s.method === "PATCH")).toBe(true))
    const patch = sent.find((s) => s.method === "PATCH")!
    expect(patch.path).toBe("/blocklist/1")
    expect(patch.body?.action).toBe("quarantine")
    expect(typeof patch.body?.expires_at).toBe("string")
    expect(patch.body?.note).toBeUndefined()

    await user.click(within(panel).getByRole("button", { name: /Delete/ }))
    await user.click(await screen.findByRole("button", { name: "Delete" }))
    await waitFor(() => expect(sent.some((s) => s.method === "DELETE" && s.path === "/blocklist/1")).toBe(true))
    await waitFor(() => expect(router.state.location.search).toBe(""))
  })

  it("offers no edit for entries from the configuration file", async () => {
    setup({ url: "/policy/blocklist?id=3" })
    const panel = await screen.findByRole("complementary", { name: "Blocklist entry" })
    await within(panel).findByText("Added by")
    expect(within(panel).getByText("config")).toBeInTheDocument()
    expect(within(panel).queryByRole("button", { name: /Delete/ })).toBeNull()
    expect(within(panel).queryByRole("button", { name: /Save/ })).toBeNull()
  })
})
