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

import type { PostureCheck, PostureDomain, PostureOverview, PostureReports, Role } from "@/api/client"
import { ToastProvider } from "@/components/toast"
import { PosturePage } from "@/pages/posture"

const hostile = '<img src=x onerror="window.__pwned=1"> <b>Reporter</b>'
const hostilePtr = '<script>window.__pwned=2</script>.evil.test'
const now = new Date().toISOString()

const tile = (family: PostureDomain["families"][number]["family"], status: PostureCheck["status"], code: string, params?: Record<string, string>) => ({
  family,
  status,
  code,
  params,
  target: "corp.test",
  since: now,
  checks: 2,
  bad: status === "warn" || status === "fail" ? 1 : 0,
})

const families = [
  tile("spf", "warn", "spf.all_softfail", { redirect: "" }),
  tile("dmarc", "fail", "dmarc.policy_none", { p: "none" }),
  tile("mx", "ok", "mx.present", { count: "2" }),
  tile("tls", "ok", "tls.expiry_ok", { days: "80", not_after: "2027-02-25" }),
]

const check = (c: Partial<PostureCheck> & Pick<PostureCheck, "family" | "name" | "status" | "code">): PostureCheck => ({
  target: "corp.test",
  since: now,
  checked_at: now,
  ...c,
})

const checks: PostureCheck[] = [
  check({
    family: "spf",
    name: "all",
    status: "warn",
    code: "spf.all_softfail",
    params: { redirect: "" },
    hint: "spf.strict_all",
    fix: { name: "corp.test", type: "TXT", value: "v=spf1 ip4:192.0.2.10 -all" },
    records: [`corp.test: v=spf1 ip4:192.0.2.10 ~all ${hostile}`],
  }),
  check({ family: "spf", name: "lookups", status: "ok", code: "spf.lookups", params: { count: "1", limit: "10" } }),
  check({ family: "dmarc", name: "policy", status: "fail", code: "dmarc.policy_none", params: { p: "none" }, hint: "dmarc.enforce" }),
  check({ family: "mx", name: "records", status: "ok", code: "mx.present", params: { count: "2" } }),
  check({
    family: "tls",
    name: "expiry",
    target: "mx.corp.test:25",
    status: "ok",
    code: "tls.expiry_ok",
    params: { days: "80", not_after: "2027-02-25" },
    cert: {
      subject: "CN=mx.corp.test",
      issuer: "CN=Lab CA",
      sans: ["mx.corp.test"],
      not_before: now,
      not_after: now,
      days_left: 80,
      key_type: "ECDSA",
      key_bits: 256,
      sig_alg: "ECDSA-SHA256",
      tls_version: "TLS 1.3",
      cipher: "TLS_AES_128_GCM_SHA256",
      chain_valid: true,
      name_match: true,
      sha256: "ab12",
    },
  }),
  check({ family: "mx", name: "host", target: "mx.corp.test", status: "info", code: "no.such_code" }),
]

const overview: PostureOverview = {
  enabled: true,
  running: false,
  interval: "6h0m0s",
  last_run: now,
  next_run: new Date(Date.now() + 3600_000).toISOString(),
  domains: [{ domain: "corp.test", status: "fail", checked_at: now, families }],
}

const detail: PostureDomain = {
  ...overview,
  domain: "corp.test",
  status: "fail",
  checked_at: now,
  families,
  checks,
  changes: [
    { at: now, key: "dmarc/policy/corp.test", family: "dmarc", from: "ok", to: "fail", code: "dmarc.policy_none" },
    { at: now, key: "spf/all/corp.test", family: "spf", from: "", to: "warn", code: "spf.all_softfail" },
  ],
  timeline: [{ day: now.slice(0, 10), status: "fail", runs: 3 }],
}

const reports: PostureReports = {
  domain: "corp.test",
  since: now,
  dmarc: {
    reports: 2,
    messages: 47,
    pass: 40,
    fail: 7,
    authenticated: 1,
    series: [{ day: now.slice(0, 10), pass: 40, fail: 7 }],
    sources: [
      { ip: "192.0.2.10", ptr: "mail.corp.test", messages: 40, pass: 40, fail: 0, dkim_pass: 40, spf_pass: 40, reporters: 1, disposition: "none", ours: true },
      { ip: "198.51.100.7", ptr: hostilePtr, messages: 7, pass: 0, fail: 7, dkim_pass: 0, spf_pass: 0, reporters: 1, disposition: "reject", ours: false },
    ],
    reporters: [{ org: hostile, reports: 2, messages: 47, pass: 40, authenticated: 1 }],
    dispositions: [{ label: "none", count: 40 }],
    list: [
      { id: "dmarc-1", org: hostile, report_id: "r1<i>x</i>", begin: now, end: now, messages: 40, pass: 40, records: 1, authenticated: true, dmarc_result: "pass", mail_from: "partner.test", message_id: "M1", policy: "p=reject", truncated: false },
      { id: "dmarc-2", org: "Forged Org", report_id: "r2", begin: now, end: now, messages: 7, pass: 0, records: 1, authenticated: false, dmarc_result: "fail", mail_from: "evil.test", message_id: "M2", policy: "p=reject", truncated: false },
    ],
  },
  tls: { reports: 0, success: 0, failure: 0, failure_types: [], failures: [], list: [] },
}

const sourceRecords = {
  ...reports,
  dmarc: {
    ...reports.dmarc,
    source_records: [
      { org: hostile, report_id: "r2", begin: now, end: now, authenticated: false, source_ip: "198.51.100.7", count: 7, disposition: "reject", dkim_aligned: "fail", spf_aligned: "fail", dkim_result: "fail", spf_result: "fail", dkim_domains: "", spf_domain: "evil.test", header_from: "corp.test", envelope_from: "evil.test" },
    ],
  },
}

type Sent = { method: string; path: string; query: URLSearchParams }

function json(body: unknown, status = 200, headers: Record<string, string> = {}) {
  return new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json", ...headers } })
}

function setup({ role = "operator" as Role, url = "/policy/posture", check: onCheck }: { role?: Role; url?: string; check?: () => Response } = {}) {
  const sent: Sent[] = []
  globalThis.fetch = vi.fn(async (req: Request) => {
    const u = new URL(req.url)
    const path = u.pathname.replace(/^\/api/, "")
    sent.push({ method: req.method, path, query: u.searchParams })
    if (path === "/auth/me") return json({ name: "u", role, auth_mode: "local" })
    if (path === "/posture") return json(overview)
    if (path === "/posture/check") return onCheck ? onCheck() : json({ done: true, running: false })
    if (path === "/posture/corp.test") return json(detail)
    if (path === "/posture/corp.test/reports") return json(u.searchParams.get("source") ? sourceRecords : reports)
    if (path === "/posture/corp.test/reports/dmarc-2") {
      return json({ kind: "dmarc", dmarc: reports.dmarc.list[1], records: sourceRecords.dmarc.source_records })
    }
    return json({})
  }) as typeof fetch
  const router = createMemoryRouter([{ path: "/policy/posture", element: <PosturePage /> }], { initialEntries: [url] })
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

const tileOf = (family: string) => document.querySelector(`[data-family="${family}"]`) as HTMLElement

describe("posture page", () => {
  it("shows one tile per family with its status and translated result", async () => {
    setup()
    await waitFor(() => expect(tileOf("spf")).not.toBeNull())
    expect(screen.getAllByTestId("posture-tiles")[0].children).toHaveLength(4)
    expect(tileOf("spf")).toHaveAttribute("data-status", "warn")
    expect(tileOf("spf")).toHaveTextContent("Ends with ~all (softfail)")
    expect(tileOf("dmarc")).toHaveAttribute("data-status", "fail")
    expect(tileOf("dmarc")).toHaveTextContent("Policy none: failing mail is delivered")
    expect(tileOf("mx")).toHaveTextContent("2 MX records")
    expect(screen.getByTestId("posture-runs")).toHaveTextContent(/Checked/)
    // One domain: no selector, the domain is shown beside the title.
    expect(screen.queryByRole("button", { name: "Domain" })).toBeNull()
    expect(screen.getAllByText("corp.test").length).toBeGreaterThan(0)
  })

  it("opens the family in the side panel through the URL", async () => {
    const user = userEvent.setup()
    const { router } = setup()
    await waitFor(() => expect(tileOf("spf")).not.toBeNull())
    await user.click(tileOf("spf"))
    expect(router.state.location.search).toContain("family=spf")
    const panel = await screen.findByRole("complementary", { name: "SPF" })
    expect(within(panel).getByText("End the record with -all so that other servers fail SPF.")).toBeInTheDocument()
    expect(within(panel).getByText("v=spf1 ip4:192.0.2.10 -all")).toBeInTheDocument()
    expect(within(panel).getByText("1 of 10 DNS lookups")).toBeInTheDocument()
    // The status history of the family: a check that appeared.
    expect(within(panel).getByText("new")).toBeInTheDocument()
    expect(within(panel).getByTestId("posture-timeline").children).toHaveLength(30)
  })

  it("shows certificate details in the panel", async () => {
    setup({ url: "/policy/posture?family=tls" })
    const cert = await screen.findByTestId("posture-cert")
    expect(cert).toHaveTextContent("CN=Lab CA")
    expect(cert).toHaveTextContent("TLS_AES_128_GCM_SHA256")
    expect(cert).toHaveTextContent("80")
  })

  it("lists checks in a table; a row opens the panel on that check", async () => {
    const user = userEvent.setup()
    const { router } = setup({ url: "/policy/posture?status=problems" })
    const row = await waitFor(() => {
      const r = document.querySelector('tr[data-check="dmarc/policy/corp.test"]')
      expect(r).not.toBeNull()
      return r as HTMLElement
    })
    // Problems only: the two bad checks.
    expect(document.querySelectorAll("tbody tr")).toHaveLength(2)
    await user.click(row)
    expect(new URLSearchParams(router.state.location.search).get("check")).toBe("dmarc/policy/corp.test")
    const panel = await screen.findByRole("complementary")
    expect(within(panel).getByText(/Move to p=quarantine/)).toBeInTheDocument()
  })

  it("shows an unknown code as it is", async () => {
    setup()
    expect(await screen.findByText("no.such_code")).toBeInTheDocument()
  })

  it("follows the tab in the URL: ?tab=dmarc shows the sources", async () => {
    const { sent } = setup({ url: "/policy/posture?tab=dmarc&since=7d" })
    expect(await screen.findByText("198.51.100.7")).toBeInTheDocument()
    expect(screen.getByRole("tab", { name: "DMARC reports" })).toHaveAttribute("aria-selected", "true")
    expect(sent.some((s) => s.path === "/posture/corp.test/reports" && s.query.get("since") === "7d")).toBe(true)
    expect(screen.getByText("85.1%")).toBeInTheDocument()
    // The unauthenticated report carries a warning badge.
    const forged = screen.getByText("Forged Org").closest("tr")!
    expect(within(forged).getByText("unauthenticated")).toBeInTheDocument()
  })

  it("filters sources and opens a source with its records", async () => {
    const user = userEvent.setup()
    const { router, sent } = setup({ url: "/policy/posture?tab=dmarc" })
    await screen.findByText("192.0.2.10")
    await user.click(screen.getByRole("button", { name: /Not ours/ }))
    expect(screen.queryByText("192.0.2.10")).toBeNull()
    await user.click(screen.getByText("198.51.100.7"))
    expect(new URLSearchParams(router.state.location.search).get("source")).toBe("198.51.100.7")
    const panel = await screen.findByRole("complementary")
    await waitFor(() => expect(within(panel).getByText("r2")).toBeInTheDocument())
    expect(sent.some((s) => s.query.get("source") === "198.51.100.7")).toBe(true)
  })

  it("opens a report in the panel", async () => {
    const user = userEvent.setup()
    const { router } = setup({ url: "/policy/posture?tab=dmarc" })
    await user.click(await screen.findByText("Forged Org"))
    expect(new URLSearchParams(router.state.location.search).get("report")).toBe("dmarc-2")
    const panel = await screen.findByRole("complementary")
    expect(await within(panel).findByText("DMARC report")).toBeInTheDocument()
    expect(within(panel).getByText("evil.test", { selector: "span" })).toBeInTheDocument()
  })

  it("renders hostile report and DNS strings as text", async () => {
    setup({ url: "/policy/posture?tab=dmarc&family=spf" })
    expect((await screen.findAllByText(hostile)).length).toBeGreaterThan(0)
    expect(screen.getByText(hostilePtr)).toBeInTheDocument()
    await screen.findByRole("complementary")
    await waitFor(() => expect(screen.getByText(/v=spf1 ip4:192.0.2.10 ~all/)).toBeInTheDocument())
    expect(document.querySelector("img, script, b, i")).toBeNull()
    expect((window as unknown as { __pwned?: number }).__pwned).toBeUndefined()
    // No link leaves the console.
    for (const a of document.querySelectorAll("a")) expect(a.getAttribute("href")).toMatch(/^\//)
  })

  it("hides Check now from an observer", async () => {
    setup({ role: "observer" })
    await waitFor(() => expect(tileOf("spf")).not.toBeNull())
    expect(screen.queryByRole("button", { name: /Check now/ })).toBeNull()
  })

  it("lets an operator run the checks", async () => {
    const user = userEvent.setup()
    const { sent } = setup()
    await user.click(await screen.findByRole("button", { name: /Check now/ }))
    expect(await screen.findByText("Checks finished.")).toBeInTheDocument()
    expect(sent.some((s) => s.method === "POST" && s.path === "/posture/check")).toBe(true)
  })

  it("says when to retry after a 429", async () => {
    const user = userEvent.setup()
    setup({ check: () => json({ error: "wait" }, 429, { "Retry-After": "12" }) })
    await user.click(await screen.findByRole("button", { name: /Check now/ }))
    expect(await screen.findByText("A check ran moments ago. Try again in 12 s.")).toBeInTheDocument()
  })
})
