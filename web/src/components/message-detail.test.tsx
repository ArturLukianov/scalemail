import { readdirSync, readFileSync, statSync } from "node:fs"
import path from "node:path"
import { render, screen, within } from "@testing-library/react"
import userEvent from "@testing-library/user-event"

import type { MessageDetail } from "@/api/client"
import { MessageDetailView } from "@/components/message-detail"

const SCRIPT = "<script>window.__pwned = true</script>"
const IMG = '<img src=x onerror="window.__pwned=true">'

// A message whose every attacker-controlled field carries markup.
const hostile: MessageDetail = {
  id: "01hostile",
  queue_id: "4AB12C",
  received_at: "2026-12-06T10:00:00Z",
  direction: "inbound",
  client_ip: "10.77.0.66",
  mail_from: "bounce@evil.test",
  header_from: `"${SCRIPT} IT Support" <helpdesk@evil.test>`,
  rcpt_to: ["alice@corp.test"],
  subject: `<b>Urgent</b> ${SCRIPT} invoice ${IMG}`,
  size: 2048,
  score: 14,
  disposition: "quarantine",
  reason: "threshold quarantine",
  state: "held",
  findings_count: 2,
  top_severity: "critical",
  envelope: {
    client_ip: "10.77.0.66",
    client_hostname: "<i>mx</i>.evil.test",
    helo: "<svg onload=alert(1)>",
    mail_from: "bounce@evil.test",
    rcpt_to: ["alice@corp.test"],
    tls: false,
  },
  findings: [
    {
      rule_id: "HEUR-DISPLAY-NAME-SPOOF",
      plugin: "heuristics",
      severity: "critical",
      score: 5,
      title: `Display name ${SCRIPT}`,
      evidence: `matched "<a href=https://evil.test/login>click</a>" ${IMG}`,
      artifact_ids: ["a1", "a3"],
      action: "none",
    },
    {
      rule_id: "EXTRACT-TYPE-MISMATCH",
      plugin: "mime",
      severity: "warning",
      score: 3,
      title: "Attachment type differs from its name",
      evidence: "invoice<script>.pdf is application/x-msdownload",
      artifact_ids: ["a2"],
    },
  ],
  artifacts: [
    { id: "a1", type: "url", value: "https://evil.test/login?next=<script>", source: "urls", location: "body.html" },
    {
      id: "a2",
      type: "attachment",
      value: `invoice${SCRIPT}.pdf.exe`,
      source: "mime",
      location: "attachment",
      attrs: { content_type: "application/pdf", detected_type: "<b>exe</b>", sha256: "ab".repeat(32) },
    },
    { id: "a3", type: "domain", value: "evil.test", normalized: "evil.test", source: "urls", location: "url:a1" },
    { id: "a4", type: "text", value: `Hello ${IMG} see https://evil.test/pay`, source: "mime", location: "body.html" },
  ],
  runs: [
    { plugin: "mime", phase: "extract", duration_ms: 0.4, findings: 1, score: 3 },
    { plugin: "heuristics", phase: "cheap", duration_ms: 1.2, findings: 1, score: 5 },
    { plugin: "llm", phase: "expensive", duration_ms: 0, skipped: "when: score >= 3 && score < 10 is false" },
    { plugin: "ioc", phase: "network", duration_ms: 20, error: `feed down ${SCRIPT}` },
  ],
  annotations: { "auth.spf": "fail", "auth.from_domain": "<b>evil.test</b>" },
  headers: [
    { name: "From", value: `"${SCRIPT} IT Support" <helpdesk@evil.test>` },
    { name: "Subject", value: `<b>Urgent</b> ${SCRIPT}` },
    { name: "List-Unsubscribe", value: "<https://evil.test/unsub>" },
  ],
  body_text: `Dear user,\n${SCRIPT}\nPay now at https://evil.test/pay?id=1 ${IMG}\n`,
}

const thresholds = { tag: 5, quarantine: 10, reject: 20 }

function renderHostile() {
  return render(<MessageDetailView message={hostile} thresholds={thresholds} />)
}

describe("MessageDetailView with hostile content", () => {
  afterEach(() => {
    delete (window as unknown as Record<string, unknown>).__pwned
  })

  it("creates no elements from message content", () => {
    const { container } = renderHostile()
    for (const tag of ["script", "img", "b", "i", "svg[onload]", "iframe", "object"]) {
      const found = [...container.querySelectorAll(tag)].filter(
        // lucide icons are <svg> elements of our own; none has handlers.
        (el) => !(el instanceof SVGElement && el.classList.contains("lucide"))
      )
      expect(found, `unexpected <${tag}>`).toHaveLength(0)
    }
    expect(container.querySelectorAll("[onerror], [onload]")).toHaveLength(0)
    expect((window as unknown as Record<string, unknown>).__pwned).toBeUndefined()
  })

  it("shows the subject as literal text", () => {
    renderHostile()
    expect(screen.getByTestId("subject").textContent).toBe(hostile.subject)
  })

  it("shows the display name and the address as literal text", () => {
    renderHostile()
    expect(screen.getByTestId("display-name").textContent).toBe(`${SCRIPT} IT Support`)
    expect(screen.getByTestId("from-address").textContent).toBe("helpdesk@evil.test")
    // The envelope sender is shown next to it and the mismatch is flagged.
    expect(screen.getByText("bounce@evil.test", { selector: "div" })).toBeInTheDocument()
  })

  it("shows the attachment name as literal text", async () => {
    renderHostile()
    await userEvent.click(screen.getByRole("tab", { name: /attachment/ }))
    expect(screen.getByText(`invoice${SCRIPT}.pdf.exe`)).toBeInTheDocument()
    expect(screen.getByText("<b>exe</b>")).toBeInTheDocument()
  })

  it("shows evidence as literal text with URLs defanged", () => {
    renderHostile()
    const findings = screen.getByTestId("findings")
    expect(
      within(findings).getByText(`matched "<a href=hxxps://evil[.]test/login>click</a>" ${IMG}`)
    ).toBeInTheDocument()
    expect(within(findings).getByText(`Display name ${SCRIPT}`)).toBeInTheDocument()
    expect(within(findings).getByText("invoice<script>.pdf is application/x-msdownload")).toBeInTheDocument()
  })

  it("never turns message URLs into links", async () => {
    const { container } = renderHostile()
    await userEvent.click(screen.getByRole("tab", { name: /url/ }))
    expect(container.querySelectorAll("a")).toHaveLength(0)
    expect(container.innerHTML).not.toMatch(/href=["']?https?:/i)
    expect(screen.getByText("hxxps://evil[.]test/login?next=<script>")).toBeInTheDocument()
  })

  it("defangs URLs in the body text and keeps markup as text", () => {
    renderHostile()
    const body = screen.getByTestId("body-text")
    expect(body.textContent).toContain("hxxps://evil[.]test/pay?id=1")
    expect(body.textContent).toContain(SCRIPT)
    expect(body.children).toHaveLength(0)
  })

  it("offers the original URL through a copy button", async () => {
    const user = userEvent.setup()
    const writeText = vi.spyOn(navigator.clipboard, "writeText")
    renderHostile()
    await user.click(screen.getByRole("tab", { name: /url/ }))
    const cell = screen.getByText("hxxps://evil[.]test/login?next=<script>").parentElement!
    await user.click(within(cell).getByRole("button", { name: "Copy original" }))
    expect(writeText).toHaveBeenCalledWith("https://evil.test/login?next=<script>")
  })

  it("shows skipped and failed plugin runs with their reasons", () => {
    renderHostile()
    expect(screen.getByText("why: when: score >= 3 && score < 10 is false")).toBeInTheDocument()
    expect(screen.getByText(`feed down ${SCRIPT}`)).toBeInTheDocument()
  })
})

// A guard against someone adding raw HTML rendering later.
describe("source", () => {
  it("never uses dangerouslySetInnerHTML", () => {
    const root = path.resolve(import.meta.dirname, "..")
    const files: string[] = []
    const walk = (d: string) => {
      for (const n of readdirSync(d)) {
        const p = path.join(d, n)
        if (statSync(p).isDirectory()) walk(p)
        else if (/\.tsx?$/.test(n) && !n.endsWith(".test.tsx")) files.push(p)
      }
    }
    walk(root)
    const offenders = files.filter((f) => readFileSync(f, "utf8").includes("dangerouslySetInnerHTML"))
    expect(offenders).toEqual([])
  })
})
