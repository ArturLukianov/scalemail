// openapi-fetch builds Request("/api/...") with the Request class it finds
// when it is loaded; Node's needs an absolute URL. Hoisted above the imports.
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
import { createMemoryRouter, RouterProvider, type RouteObject } from "react-router"

import { api, setUnauthorizedHandler, type MessageDetail, type MessageSummary, type Role, type User } from "@/api/client"
import { Layout } from "@/components/layout"
import { MessageView } from "@/components/message-view"
import { ThemeProvider } from "@/components/theme"
import { ToastProvider } from "@/components/toast"
import { TooltipProvider } from "@/components/ui/tooltip"
import { safeNext } from "@/lib/auth"
import { LoginPage } from "@/pages/login"
import { QuarantinePage } from "@/pages/quarantine"
import { UsersPage } from "@/pages/users"

interface Call {
  method: string
  path: string
  headers: Headers
  body: unknown
}

type Handler = (c: Call) => Response | undefined

const json = (v: unknown, status = 200) =>
  new Response(status === 204 ? null : JSON.stringify(v), { status, headers: { "Content-Type": "application/json" } })

/** Replaces fetch: each request goes to the first handler that answers. */
function mockApi(...handlers: Handler[]) {
  const calls: Call[] = []
  globalThis.fetch = vi.fn(async (req: Request) => {
    const text = req.method === "GET" ? "" : await req.text()
    const c = { method: req.method, path: new URL(req.url).pathname, headers: req.headers, body: text ? JSON.parse(text) : undefined }
    calls.push(c)
    for (const h of handlers) {
      const r = h(c)
      if (r) return r
    }
    return json({ error: "not found" }, 404)
  }) as typeof fetch
  return calls
}

const meAs = (role: Role, name = "u"): Handler => (c) =>
  c.path === "/api/auth/me" ? json({ name, role, auth_mode: "local" }) : undefined

function renderRoutes(routes: RouteObject[], initial: string) {
  const router = createMemoryRouter(routes, { initialEntries: [initial] })
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  render(
    <ThemeProvider>
    <QueryClientProvider client={qc}>
      <ToastProvider>
        <TooltipProvider>
          <RouterProvider router={router} />
        </TooltipProvider>
      </ToastProvider>
    </QueryClientProvider>
    </ThemeProvider>
  )
  return router
}

describe("login", () => {
  it("accepts only paths of the console as the place to return to", () => {
    expect(safeNext("/quarantine?q=x")).toBe("/quarantine?q=x")
    for (const bad of [null, "", "https://evil.test", "//evil.test", "/\\evil.test", "/login?next=/x", "quarantine"]) {
      expect(safeNext(bad)).toBe("/")
    }
  })

  it("shows one error for wrong credentials, then signs in and goes back", async () => {
    const user = userEvent.setup()
    let signedIn = false
    const calls = mockApi((c) => {
      if (c.path === "/api/auth/me") return signedIn ? json({ name: "alice", role: "operator", auth_mode: "local" }) : json({ error: "sign in first" }, 401)
      if (c.path === "/api/auth/login") {
        const b = c.body as { name: string; password: string }
        if (b.password !== "correct horse battery") return json({ error: "wrong user name or password" }, 401)
        signedIn = true
        return json({ name: "alice", role: "operator", auth_mode: "local" })
      }
    })
    const router = renderRoutes(
      [
        { path: "/login", Component: LoginPage },
        { path: "/quarantine", element: <p>quarantine page</p> },
      ],
      "/login?next=%2Fquarantine"
    )
    const name = await screen.findByLabelText("User name")
    await user.type(name, "alice")
    await user.type(screen.getByLabelText("Password"), "nope")
    await user.click(screen.getByRole("button", { name: /Sign in/ }))
    expect(await screen.findByRole("alert")).toHaveTextContent("Wrong user name or password")
    expect(router.state.location.pathname).toBe("/login")

    await user.clear(screen.getByLabelText("Password"))
    await user.type(screen.getByLabelText("Password"), "correct horse battery")
    await user.click(screen.getByRole("button", { name: /Sign in/ }))
    await screen.findByText("quarantine page")
    const login = calls.filter((c) => c.path === "/api/auth/login").at(-1)!
    expect(login.method).toBe("POST")
    expect(login.headers.get("X-Requested-With")).toBeTruthy()
    expect(login.headers.get("Content-Type")).toMatch(/application\/json/)
  })

  it("says when sign-in is throttled", async () => {
    const user = userEvent.setup()
    mockApi((c) => {
      if (c.path === "/api/auth/me") return json({ error: "sign in first" }, 401)
      if (c.path === "/api/auth/login") return json({ error: "too many failed sign-ins" }, 429)
    })
    renderRoutes([{ path: "/login", Component: LoginPage }], "/login")
    await user.type(await screen.findByLabelText("User name"), "alice")
    await user.type(screen.getByLabelText("Password"), "whatever it is")
    await user.click(screen.getByRole("button", { name: /Sign in/ }))
    expect(await screen.findByRole("alert")).toHaveTextContent("Too many failed attempts")
  })

  it("switches the language from the select at the foot of the page", async () => {
    const user = userEvent.setup()
    mockApi((c) => (c.path === "/api/auth/me" ? json({ error: "sign in first" }, 401) : undefined))
    renderRoutes([{ path: "/login", Component: LoginPage }], "/login")
    expect(await screen.findByRole("heading", { name: "Sign in to Scalemail" })).toBeInTheDocument()
    await user.selectOptions(screen.getByRole("combobox", { name: "Language" }), "ru")
    expect(await screen.findByRole("heading", { name: "Вход в Scalemail" })).toBeInTheDocument()
    expect(screen.getByLabelText("Имя пользователя")).toBeInTheDocument()
    expect(screen.getByRole("combobox", { name: "Язык" })).toHaveValue("ru")
    expect(localStorage.getItem("scalemail-lang")).toBe("ru")
    expect(document.documentElement.lang).toBe("ru")
    expect(document.title).toBe("Вход · Scalemail")
  })

  it("goes straight on when there is no login (auth mode none)", async () => {
    mockApi((c) => (c.path === "/api/auth/me" ? json({ name: "anonymous", role: "admin", auth_mode: "none" }) : undefined))
    renderRoutes(
      [
        { path: "/login", Component: LoginPage },
        { path: "/", element: <p>overview page</p> },
      ],
      "/login"
    )
    await screen.findByText("overview page")
  })

  it("calls the 401 handler for any request but a failed login", async () => {
    const onUnauthorized = vi.fn()
    setUnauthorizedHandler(onUnauthorized)
    mockApi(() => json({ error: "sign in first" }, 401))
    await api.POST("/auth/login", { body: { name: "a", password: "b" } })
    expect(onUnauthorized).not.toHaveBeenCalled()
    await api.GET("/messages", { params: { query: {} } })
    expect(onUnauthorized).toHaveBeenCalledTimes(1)
    setUnauthorizedHandler(undefined)
  })
})

const held: MessageSummary = {
  id: "m1",
  received_at: "2026-12-06T10:00:00Z",
  direction: "inbound",
  mail_from: "x@evil.test",
  rcpt_to: ["alice@corp.test"],
  subject: "Pay now",
  size: 100,
  score: 12,
  disposition: "quarantine",
  state: "held",
  findings_count: 0,
}

const detail: MessageDetail = {
  ...held,
  envelope: { mail_from: "x@evil.test", rcpt_to: ["alice@corp.test"], tls: false },
  findings: [],
  artifacts: [],
  runs: [],
  annotations: {},
  headers: [],
}

const mailApi: Handler = (c) => {
  if (c.path === "/api/messages") return json({ items: [held] })
  if (c.path === "/api/messages/m1") return json(detail)
  if (c.path === "/api/config") return json({ thresholds: { tag: 5, quarantine: 10, reject: 20 }, local_domains: [], plugins: [] })
}

describe("role gating", () => {
  it("observers get no selection or actions in quarantine", async () => {
    mockApi(meAs("observer"), mailApi)
    renderRoutes([{ path: "/quarantine", Component: QuarantinePage }], "/quarantine")
    await screen.findByText("Pay now")
    // Wait for /auth/me to settle before asserting absence.
    await waitFor(() => expect(globalThis.fetch).toHaveBeenCalledWith(expect.objectContaining({ url: expect.stringContaining("/api/auth/me") })))
    expect(screen.queryByRole("checkbox")).toBeNull()
  })

  it("operators can select held mail", async () => {
    mockApi(meAs("operator"), mailApi)
    renderRoutes([{ path: "/quarantine", Component: QuarantinePage }], "/quarantine")
    await screen.findByText("Pay now")
    expect(await screen.findAllByRole("checkbox")).not.toHaveLength(0)
  })

  it("the message panel shows release and delete to operators only", async () => {
    mockApi(meAs("observer"), mailApi)
    renderRoutes([{ path: "/", element: <MessageView id="m1" /> }], "/")
    await screen.findByRole("link", { name: /Original/ })
    await new Promise((r) => setTimeout(r, 20))
    expect(screen.queryByRole("button", { name: /Release/ })).toBeNull()
    expect(screen.queryByRole("button", { name: /Delete/ })).toBeNull()
  })

  it("operators see release and delete in the message panel", async () => {
    mockApi(meAs("operator"), mailApi)
    renderRoutes([{ path: "/", element: <MessageView id="m1" /> }], "/")
    expect(await screen.findByRole("button", { name: /Release/ })).toBeInTheDocument()
    expect(screen.getByRole("button", { name: /Delete/ })).toBeInTheDocument()
  })
})

describe("users page", () => {
  const users: User[] = [
    { name: "root", role: "admin", disabled: false, created_at: "2026-12-01T10:00:00Z", last_login_at: "2026-12-06T09:00:00Z" },
    { name: "bob", role: "observer", disabled: false, created_at: "2026-12-02T10:00:00Z" },
  ]
  const usersApi: Handler = (c) => {
    if (c.path === "/api/users" && c.method === "GET") return json({ items: users })
    if (c.path === "/api/users" && c.method === "POST") {
      const b = c.body as { name: string; role: Role }
      return json({ name: b.name, role: b.role, disabled: false, created_at: "2026-12-07T10:00:00Z" }, 201)
    }
    if (c.path.startsWith("/api/users/") && c.method === "DELETE") return json(null, 204)
    if (c.path.startsWith("/api/users/") && c.method === "PATCH") return json({ ...users[1], ...(c.body as object) })
  }

  it("lists users and adds one", async () => {
    const user = userEvent.setup()
    const calls = mockApi(meAs("admin", "root"), usersApi)
    renderRoutes([{ path: "/admin/users", Component: UsersPage }], "/admin/users")
    const rows = await screen.findAllByRole("row")
    expect(rows).toHaveLength(3)
    expect(within(rows[1]).getByText("Administrator")).toBeInTheDocument()
    expect(within(rows[2]).getByText("never")).toBeInTheDocument()
    // One's own account cannot be deleted or disabled.
    await waitFor(() => expect(within(rows[1]).getByRole("button", { name: "Delete root" })).toBeDisabled())
    expect(within(rows[2]).getByRole("button", { name: "Delete bob" })).toBeEnabled()

    await user.click(screen.getByRole("button", { name: /Add user/ }))
    const dialog = await screen.findByRole("alertdialog")
    await user.type(within(dialog).getByLabelText("User name"), "carol")
    await user.click(within(dialog).getByRole("button", { name: "Operator" }))
    await user.type(within(dialog).getByLabelText("Password"), "short")
    expect(within(dialog).getByText("At least 12 characters")).toBeInTheDocument()
    const submit = within(dialog).getByRole("button", { name: "Add user" })
    expect(submit).toBeDisabled()
    await user.clear(within(dialog).getByLabelText("Password"))
    await user.type(within(dialog).getByLabelText("Password"), "a long enough secret")
    await user.type(within(dialog).getByLabelText("Repeat password"), "a long enough secret")
    await user.click(submit)
    await waitFor(() => expect(calls.some((c) => c.method === "POST" && c.path === "/api/users")).toBe(true))
    const post = calls.find((c) => c.method === "POST" && c.path === "/api/users")!
    expect(post.body).toEqual({ name: "carol", role: "operator", password: "a long enough secret" })
    expect(post.headers.get("X-Requested-With")).toBeTruthy()
  })

  it("deletes a user after confirmation", async () => {
    const user = userEvent.setup()
    const calls = mockApi(meAs("admin", "root"), usersApi)
    renderRoutes([{ path: "/admin/users", Component: UsersPage }], "/admin/users")
    await user.click(await screen.findByRole("button", { name: "Delete bob" }))
    const dialog = await screen.findByRole("alertdialog")
    expect(within(dialog).getByText("Delete bob?")).toBeInTheDocument()
    expect(calls.some((c) => c.method === "DELETE")).toBe(false)
    await user.click(within(dialog).getByRole("button", { name: "Delete" }))
    await waitFor(() => expect(calls.some((c) => c.method === "DELETE" && c.path === "/api/users/bob")).toBe(true))
  })

  it("changes a role", async () => {
    const user = userEvent.setup()
    const calls = mockApi(meAs("admin", "root"), usersApi)
    renderRoutes([{ path: "/admin/users", Component: UsersPage }], "/admin/users")
    await user.click(await screen.findByRole("button", { name: "Change role of bob" }))
    const dialog = await screen.findByRole("alertdialog")
    await user.click(within(dialog).getByRole("button", { name: "Operator" }))
    await user.click(within(dialog).getByRole("button", { name: "Change role" }))
    await waitFor(() => expect(calls.some((c) => c.method === "PATCH")).toBe(true))
    expect(calls.find((c) => c.method === "PATCH")!.body).toEqual({ role: "operator" })
  })
})

describe("sidebar", () => {
  const layout = () => renderRoutes([{ element: <Layout />, children: [{ path: "/", element: <p>page</p> }] }], "/")

  it("shows the signed-in user and administration to an administrator", async () => {
    mockApi(meAs("admin", "root"))
    layout()
    await screen.findByText("page")
    expect(screen.getByRole("link", { name: "Users" })).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Audit log" })).toBeInTheDocument()
    expect(await screen.findByRole("button", { name: "Signed in as root" })).toBeInTheDocument()
  })

  it("hides users from operators", async () => {
    mockApi(meAs("operator"))
    layout()
    await screen.findByText("page")
    expect(screen.queryByRole("link", { name: "Users" })).toBeNull()
    expect(screen.getByRole("link", { name: "Audit log" })).toBeInTheDocument()
  })

  it("hides administration from observers", async () => {
    mockApi(meAs("observer"))
    layout()
    await screen.findByText("page")
    expect(screen.queryByRole("button", { name: "Administration" })).toBeNull()
    expect(screen.queryByRole("link", { name: "Audit log" })).toBeNull()
  })

  const problemsApi: Handler = (c) =>
    c.path === "/api/stats/problems"
      ? json({
          plugins: [{ plugin: "llm", runs: 5, errors: 2, slow: false, p95_ms: 1, timeout_ms: 20000, unhealthy: false }],
          feeds: [{ name: "a", last_error: "x" }, { name: "b", last_error: "y" }],
        })
      : undefined

  it("marks Plugins and Feeds when they have problems", async () => {
    mockApi(meAs("observer"), problemsApi)
    layout()
    expect(await screen.findByText("2")).toBeInTheDocument()
    expect(screen.getByRole("link", { name: /Plugins/ })).toHaveTextContent("Plugins1")
    expect(screen.getByRole("link", { name: /Feeds/ })).toHaveTextContent("Feeds2")
    expect(screen.getByRole("link", { name: "Campaigns" })).toHaveAttribute("href", "/campaigns")
  })

  it("shows the problem dots in the collapsed sidebar too", async () => {
    localStorage.setItem("scalemail-sidebar", "collapsed")
    try {
      mockApi(meAs("observer"), problemsApi)
      layout()
      const plugins = await screen.findByRole("link", { name: "Plugins" })
      await waitFor(() => expect(plugins.querySelector(".bg-tone-red")).not.toBeNull())
      expect(screen.getByRole("link", { name: "Feeds" }).querySelector(".bg-tone-red")).not.toBeNull()
      expect(screen.getByRole("link", { name: "Rules" }).querySelector(".bg-tone-red")).toBeNull()
    } finally {
      localStorage.removeItem("scalemail-sidebar")
    }
  })

  it("switches the language from the user menu, remembers it and sets the page language", async () => {
    mockApi(meAs("admin", "root"))
    const user = userEvent.setup()
    layout()
    await user.click(await screen.findByRole("button", { name: "Signed in as root" }))
    await user.click(await screen.findByRole("menuitemradio", { name: "Русский" }))
    expect(await screen.findByRole("link", { name: "Обзор" })).toBeInTheDocument()
    expect(screen.getByRole("link", { name: "Пользователи" })).toBeInTheDocument()
    expect(screen.queryByRole("link", { name: "Users" })).toBeNull()
    expect(localStorage.getItem("scalemail-lang")).toBe("ru")
    expect(document.documentElement.lang).toBe("ru")
    expect(document.title).toBe("Обзор · Scalemail")
    await waitFor(() => expect(screen.queryByRole("menu")).toBeNull())

    await user.click(screen.getByRole("button", { name: "Вы вошли как root" }))
    await user.click(await screen.findByRole("menuitemradio", { name: "English" }))
    expect(await screen.findByRole("link", { name: "Overview" })).toBeInTheDocument()
    expect(localStorage.getItem("scalemail-lang")).toBe("en")
    expect(document.documentElement.lang).toBe("en")
  })

  it("offers the language without login", async () => {
    mockApi((c) => (c.path === "/api/auth/me" ? json({ name: "anonymous", role: "admin", auth_mode: "none" }) : undefined))
    const user = userEvent.setup()
    layout()
    await user.click(await screen.findByRole("button", { name: "Language: English" }))
    await user.click(await screen.findByRole("menuitemradio", { name: "Русский" }))
    expect(await screen.findByRole("button", { name: "Язык: Русский" })).toBeInTheDocument()
    expect(localStorage.getItem("scalemail-lang")).toBe("ru")
  })

  it("has no user menu without login", async () => {
    mockApi((c) => (c.path === "/api/auth/me" ? json({ name: "anonymous", role: "admin", auth_mode: "none" }) : undefined))
    layout()
    await screen.findByText("page")
    expect(screen.queryByRole("button", { name: /Signed in as/ })).toBeNull()
    expect(screen.queryByRole("link", { name: "Users" })).toBeNull()
  })
})
