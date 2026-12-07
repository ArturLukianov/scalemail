// openapi-fetch builds Request("/api/...") with the Request class it finds
// when it is loaded; Node's needs an absolute URL, which a browser would
// resolve against the page. Hoisted above the imports.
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

import type { ContextState, Role } from "@/api/client"
import { ToastProvider } from "@/components/toast"
import { ContextPage } from "@/pages/context"

const limits = {
  max_bytes: 16384,
  name_runes: 200,
  domains: 50,
  domain_bytes: 253,
  people: 50,
  partners: 50,
  services: 30,
  entry_name_runes: 100,
  role_runes: 100,
  address_bytes: 254,
  entry_domains: 10,
  note_runes: 300,
  procedures: 20,
  topic_runes: 100,
  procedure_runes: 2000,
  notes_runes: 2000,
  trusted_domains: 50,
}

const configValue = {
  name: "",
  domains: ["corp.test"],
  people: [],
  partners: [],
  services: [],
  procedures: [],
  notes: "",
  trusted_domains: [],
}

const edited: ContextState = {
  context: {
    ...configValue,
    name: "Corp <b>Test</b>",
    people: [{ name: "Alice Lab", address: "alice@corp.test", role: "CEO" }],
    procedures: [{ topic: "Password reset", text: "<script>window.__pwned=1</script> never by e-mail" }],
  },
  config: configValue,
  source: "edited",
  updated_at: "2026-12-06T10:00:00Z",
  revision: "abc",
  limits,
}

interface Call {
  method: string
  headers: Headers
  body: string
}

function setup(initial: ContextState, answer?: (c: Call) => Response, role: Role = "operator") {
  const calls: Call[] = []
  let state = initial
  globalThis.fetch = vi.fn(async (req: Request) => {
    if (new URL(req.url).pathname === "/api/auth/me")
      return new Response(JSON.stringify({ name: "u", role, auth_mode: "local" }), { headers: { "Content-Type": "application/json" } })
    const call = { method: req.method, headers: req.headers, body: req.method === "GET" ? "" : await req.text() }
    calls.push(call)
    if (call.method !== "GET" && answer) return answer(call)
    if (call.method === "PUT") state = { ...state, source: "edited", context: JSON.parse(call.body), revision: "new" }
    if (call.method === "DELETE") state = { ...state, source: "config", context: state.config, revision: "cfg", updated_at: undefined }
    return new Response(JSON.stringify(state), { status: 200, headers: { "Content-Type": "application/json" } })
  }) as typeof fetch
  const router = createMemoryRouter(
    [
      { path: "/policy/context", element: <ContextPage /> },
      { path: "/policy", element: <p>policy page</p> },
    ],
    { initialEntries: ["/policy/context"] }
  )
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <RouterProvider router={router} />
      </ToastProvider>
    </QueryClientProvider>
  )
  return { calls, router }
}

describe("company context page", () => {
  it("shows the value as text and saves an edit with the CSRF header", async () => {
    const user = userEvent.setup()
    const { calls } = setup(edited)
    const name = await screen.findByLabelText("Name", { selector: "#ctx-name" })
    expect(name).toHaveValue("Corp <b>Test</b>")
    expect(screen.getByDisplayValue(/<script>/)).toBeInTheDocument()
    expect(document.querySelector("main script, script[src]")).toBeNull()
    expect(screen.getByText("edited in the console")).toBeInTheDocument()
    expect(screen.getByText(/may be an external service/)).toBeInTheDocument()

    const save = screen.getByRole("button", { name: /Save/ })
    expect(save).toBeDisabled()
    await user.clear(name)
    await user.type(name, "  Corp   Test ")
    expect(save).toBeEnabled()
    await user.click(save)
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true))
    const put = calls.find((c) => c.method === "PUT")!
    expect(put.headers.get("X-Requested-With")).toBeTruthy()
    expect(put.headers.get("Content-Type")).toMatch(/application\/json/)
    expect(JSON.parse(put.body).name).toBe("Corp Test")
    await screen.findByText(/applies from the next message/)
  })

  it("blocks saving while a field is invalid and shows the server's problems", async () => {
    const user = userEvent.setup()
    setup(edited, () =>
      new Response(
        JSON.stringify({ error: "company context: people[0].role: no", problems: [{ field: "people[0].role", message: "refused by the server" }] }),
        { status: 400, headers: { "Content-Type": "application/json" } }
      )
    )
    await user.click(await screen.findByRole("tab", { name: /People/ }))
    const address = await screen.findByLabelText("Address")
    await user.clear(address)
    await user.type(address, "Alice <alice@corp.test>")
    expect(screen.getByText(/is not an e-mail address/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Save/ })).toBeDisabled()
    await user.clear(address)
    await user.type(address, "alice@corp.test")
    await user.type(screen.getByLabelText("Role"), "!")
    await user.click(screen.getByRole("button", { name: /Save/ }))
    expect(await screen.findByText("refused by the server")).toBeInTheDocument()
  })

  it("edits the trusted domains and checks them", async () => {
    const user = userEvent.setup()
    const { calls } = setup(edited)
    await user.click(await screen.findByRole("tab", { name: /Trusted domains/ }))
    const input = await screen.findByLabelText("Trusted domains", { selector: "input" })
    await user.type(input, "https://payroll.test/{Enter}")
    expect(screen.getByText(/not a domain name/)).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Save/ })).toBeDisabled()
    await user.click(screen.getByRole("button", { name: "Remove https://payroll.test/" }))
    await user.type(input, "Payroll.TEST{Enter}")
    await user.click(screen.getByRole("button", { name: /Save/ }))
    await waitFor(() => expect(calls.some((c) => c.method === "PUT")).toBe(true))
    expect(JSON.parse(calls.find((c) => c.method === "PUT")!.body).trusted_domains).toEqual(["payroll.test"])
  })

  it("resets to the configuration file after a confirmation", async () => {
    const user = userEvent.setup()
    const { calls } = setup(edited)
    await user.click(await screen.findByRole("button", { name: /Reset to configuration file/ }))
    const dialog = await screen.findByRole("alertdialog")
    expect(calls.some((c) => c.method === "DELETE")).toBe(false)
    await user.click(within(dialog).getByRole("button", { name: "Reset" }))
    await waitFor(() => expect(calls.some((c) => c.method === "DELETE")).toBe(true))
    expect(calls.find((c) => c.method === "DELETE")!.headers.get("X-Requested-With")).toBeTruthy()
    expect(await screen.findByText("from the configuration file")).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Reset to configuration file/ })).toBeDisabled()
  })

  it("asks before leaving with unsaved changes", async () => {
    const user = userEvent.setup()
    const { router } = setup(edited)
    await user.type(await screen.findByLabelText("Name", { selector: "#ctx-name" }), "x")
    void router.navigate("/policy")
    const dialog = await screen.findByRole("alertdialog")
    await user.click(within(dialog).getByRole("button", { name: "Cancel" }))
    expect(router.state.location.pathname).toBe("/policy/context")
    void router.navigate("/policy")
    await user.click(within(await screen.findByRole("alertdialog")).getByRole("button", { name: "Leave" }))
    await screen.findByText("policy page")
  })

  it("is read-only for observers", async () => {
    setup(edited, undefined, "observer")
    const name = await screen.findByLabelText("Name", { selector: "#ctx-name" })
    await waitFor(() => expect(name).toBeDisabled())
    expect(screen.queryByRole("button", { name: /Save/ })).toBeNull()
    expect(screen.queryByRole("button", { name: /Reset to configuration file/ })).toBeNull()
    // The section tabs still work.
    expect(screen.getAllByRole("tab")[1]).toBeEnabled()
  })
})
