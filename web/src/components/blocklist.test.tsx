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

import type { BlocklistEntry, Role } from "@/api/client"
import { BlockSender } from "@/components/blocklist"
import { ToastProvider } from "@/components/toast"
import { entryIds, guessKind } from "@/lib/blocklist"

const blocked: BlocklistEntry = {
  id: 42,
  kind: "domain",
  value: "evil.test",
  display: "evil.test",
  action: "reject",
  note: "",
  source: "console",
  expired: false,
  created_by: "op",
  created_at: "2026-12-06T10:00:00Z",
  updated_at: "2026-12-06T10:00:00Z",
  hits: 1,
}

function setup(role: Role, entries: BlocklistEntry[] = []) {
  const posts: Record<string, unknown>[] = []
  const lookups: string[][] = []
  globalThis.fetch = vi.fn(async (req: Request) => {
    const u = new URL(req.url)
    const json = (b: unknown, status = 200) => new Response(JSON.stringify(b), { status, headers: { "Content-Type": "application/json" } })
    if (u.pathname === "/api/auth/me") return json({ name: "u", role, auth_mode: "local" })
    if (u.pathname === "/api/blocklist/lookup") {
      const values = u.searchParams.getAll("value")
      lookups.push(values)
      return json({ items: values.map((v) => ({ value: v, entries })) })
    }
    if (u.pathname === "/api/blocklist" && req.method === "POST") {
      const body = JSON.parse(await req.text())
      posts.push(body)
      return json({ ...blocked, id: 43, kind: body.kind, value: body.value, display: body.value }, 201)
    }
    return json({})
  }) as typeof fetch
  const router = createMemoryRouter(
    [{ path: "/", element: <BlockSender from="Mallory@Evil.test" envelope="bounce@mail.evil.test" /> }, { path: "/policy/blocklist", element: <p>list</p> }],
    { initialEntries: ["/"] }
  )
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <RouterProvider router={router} />
      </ToastProvider>
    </QueryClientProvider>
  )
  return { posts, lookups, router }
}

describe("block sender", () => {
  it("offers the address and the domain of From and envelope to operators", async () => {
    const user = userEvent.setup()
    const { posts, lookups } = setup("operator")
    const trigger = await screen.findByRole("button", { name: "Block sender" })
    // Opened from the keyboard: jsdom's pointer events do not open the menu.
    trigger.focus()
    await user.keyboard("{Enter}")
    expect(lookups[0]).toEqual(["mallory@evil.test", "bounce@mail.evil.test"])
    const items = (await screen.findAllByRole("menuitem")).map((e) => e.textContent)
    expect(items).toEqual(["mallory@evil.test", "evil.test", "bounce@mail.evil.test", "mail.evil.test"])
    await user.click(screen.getAllByRole("menuitem")[1])
    expect(screen.getByLabelText("Domain and its subdomains")).toHaveValue("evil.test")
    await user.click(screen.getByRole("button", { name: "Block" }))
    await waitFor(() => expect(posts).toHaveLength(1))
    expect(posts[0]).toMatchObject({ value: "evil.test", kind: "domain", action: "reject" })
  })

  it("shows the blocked state with a link to the entry", async () => {
    const user = userEvent.setup()
    const { router } = setup("operator", [blocked])
    const link = await screen.findByRole("link", { name: /Blocked/ })
    expect(screen.queryByRole("button", { name: "Block sender" })).toBeNull()
    await user.click(link)
    expect(router.state.location.pathname + router.state.location.search).toBe("/policy/blocklist?id=42")
  })

  it("offers nothing to observers but shows the state", async () => {
    setup("observer")
    await waitFor(() => expect(globalThis.fetch).toHaveBeenCalledTimes(2))
    expect(screen.queryByRole("button", { name: "Block sender" })).toBeNull()
  })

  it("observers still see that a sender is blocked", async () => {
    setup("observer", [blocked])
    expect(await screen.findByRole("link", { name: /Blocked/ })).toBeInTheDocument()
  })
})

describe("blocklist helpers", () => {
  it("guesses the kind like the server", () => {
    expect(guessKind("a@b.test")).toBe("address")
    expect(guessKind("<a@b.test>")).toBe("address")
    expect(guessKind("@b.test")).toBe("domain")
    expect(guessKind("b.test")).toBe("domain")
  })
  it("takes only numeric entry IDs from the annotation", () => {
    expect(entryIds("12,15")).toEqual(["12", "15"])
    expect(entryIds("12,javascript:alert(1),../x")).toEqual(["12"])
    expect(entryIds(undefined)).toEqual([])
  })
})
