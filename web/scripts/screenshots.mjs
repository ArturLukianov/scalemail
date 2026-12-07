// Drives the console as served by a running gateway (not the Vite dev
// server, so the real Content-Security-Policy applies), records CSP
// violations and console errors, and writes screenshots of every page in
// light and dark theme to docs/screenshots/.
//
//   SCALEMAIL_URL=http://127.0.0.1:18081 pnpm screenshots
//
// The gateway should hold seed data (gateway -seed 300). With
// SCALEMAIL_ACTIONS=1 it also releases and deletes one held message each.
import { mkdirSync } from "node:fs"
import path from "node:path"
import { chromium } from "@playwright/test"

const base = process.env.SCALEMAIL_URL ?? "http://127.0.0.1:8080"
const out = path.resolve(import.meta.dirname, "../../docs/screenshots")
mkdirSync(out, { recursive: true })

const api = async (p) => (await fetch(base + p)).json()
const hostile = (await api("/api/messages?q=script&limit=1")).items[0]
const held = (await api("/api/messages?state=held&limit=1")).items[0]
if (!hostile || !held) throw new Error("no seed data: run gateway -seed 300 first")
// A message whose findings point at text in its body or headers, for the highlight view.
const candidates = (await api("/api/messages?min_score=10&limit=40")).items
let marked = hostile
for (const c of candidates) {
  const d = await api(`/api/messages/${c.id}`)
  const ids = new Set(d.findings.flatMap((f) => f.artifact_ids ?? []))
  const vals = d.artifacts.filter((a) => ids.has(a.id)).map((a) => a.value.toLowerCase())
  const text = `${d.body_text ?? ""}\n${d.headers.map((h) => h.value).join("\n")}`.toLowerCase()
  if (vals.some((v) => v.length >= 3 && text.includes(v))) {
    marked = c
    break
  }
}
const topRule = (await api("/api/stats/overview?since=30d")).top_rules[0]?.rule_id ?? "HEUR-DISPLAY-NAME-SPOOF"

const pages = [
  ["overview", "/"],
  ["messages", "/messages"],
  ["messages-filtered", "/messages?disposition=quarantine&min_score=10"],
  ["messages-panel", `/messages?id=${marked.id}`],
  ["message-hostile", `/messages/${hostile.id}`],
  ["message-held", `/messages/${held.id}`],
  ["quarantine", "/quarantine"],
  ["rules", "/rules"],
  ["rules-panel", `/rules?rule=${encodeURIComponent(topRule)}`],
  ["plugins", "/plugins"],
  ["plugins-panel", "/plugins?plugin=heuristics"],
  ["feeds", "/feeds"],
  ["policy", "/policy"],
  ["context", "/policy/context"],
  ["audit", "/admin/audit"],
  ["not-found", "/no-such-page"],
]

const browser = await chromium.launch({ executablePath: process.env.CHROMIUM || undefined })
const problems = []

for (const theme of ["light", "dark"]) {
  const ctx = await browser.newContext({
    viewport: { width: 1440, height: 900 },
    colorScheme: theme,
    permissions: ["clipboard-read", "clipboard-write"],
  })
  // Report CSP violations from inside the page as console messages.
  await ctx.addInitScript(() => {
    document.addEventListener("securitypolicyviolation", (e) => {
      console.error(`CSP violation: ${e.violatedDirective} blocked ${e.blockedURI || "inline"} (${e.sourceFile}:${e.lineNumber}) sample=${e.sample}`)
    })
  })
  const page = await ctx.newPage()
  page.on("console", (m) => {
    if (m.type() === "error" || m.type() === "warning") problems.push(`[${theme}] ${page.url()} ${m.type()}: ${m.text()}`)
  })
  page.on("pageerror", (e) => problems.push(`[${theme}] ${page.url()} pageerror: ${e.message}`))
  page.on("dialog", (d) => {
    problems.push(`[${theme}] JavaScript dialog opened: ${d.message()}`)
    void d.dismiss()
  })

  const shot = (name, opts = {}) => page.screenshot({ path: path.join(out, `${name}-${theme}.png`), ...opts })

  for (const [name, url] of pages) {
    await page.goto(base + url, { waitUntil: "networkidle" })
    await page.waitForTimeout(400)
    if (name === "message-hostile" || name === "messages-panel") {
      const scripts = await page.locator("main script, main img, main iframe").count()
      if (scripts) problems.push(`[${theme}] ${name}: message produced ${scripts} script/img/iframe elements`)
      if (await page.evaluate(() => window.__pwned)) problems.push(`[${theme}] hostile markup executed`)
    }
    await shot(name, { fullPage: name.startsWith("message-") || name === "context" })
  }

  // A finding highlighted in the body, with its tooltip, in the side panel.
  await page.goto(base + `/messages?id=${marked.id}`, { waitUntil: "networkidle" })
  const mark = page.locator("aside mark").first()
  if (await mark.count()) {
    await mark.scrollIntoViewIfNeeded()
    await mark.hover()
    await page.getByText("Click to show the finding").waitFor()
    await page.waitForTimeout(200)
    await shot("highlight")
  } else {
    problems.push(`[${theme}] no highlighted finding in message ${marked.id}`)
  }

  // The summary worded by the model, when the gateway has a summary: block
  // (point it at a fake endpoint; never a paid API from this script).
  await page.goto(base + "/", { waitUntil: "networkidle" })
  const writeUp = page.getByRole("button", { name: "Write up" })
  if (await writeUp.count()) {
    await writeUp.click()
    await page.locator("figure blockquote").waitFor()
    await page.waitForTimeout(200)
    await shot("overview-summary")
  }

  // The filter menu open.
  await page.goto(base + "/messages?disposition=quarantine", { waitUntil: "networkidle" })
  await page.getByRole("button", { name: "Filter by verdict" }).click()
  await page.getByRole("menu").waitFor()
  await page.waitForTimeout(200)
  await shot("filter-menu")
  await page.keyboard.press("Escape")

  // Keyboard: j, j, Enter opens the second row in the panel, j moves the
  // panel along, Esc closes it.
  await page.goto(base + "/messages", { waitUntil: "networkidle" })
  await page.keyboard.press("j")
  await page.keyboard.press("j")
  await page.keyboard.press("Enter")
  await page.waitForURL(/[?&]id=/)
  const first = new URL(page.url()).searchParams.get("id")
  await page.waitForTimeout(300)
  await page.keyboard.press("j")
  // History replaceState fires no load event, so wait on location itself.
  await page.waitForFunction((f) => {
    const id = new URLSearchParams(location.search).get("id")
    return id && id !== f
  }, first)
  await page.keyboard.press("Escape")
  await page.waitForFunction(() => !new URLSearchParams(location.search).has("id"))

  // Confirmation dialog, screenshot only (cancelled).
  await page.goto(base + `/messages/${held.id}`, { waitUntil: "networkidle" })
  await page.getByRole("button", { name: "Delete" }).click()
  await page.getByRole("alertdialog").waitFor()
  await page.waitForTimeout(300)
  await shot("confirm-delete")
  await page.getByRole("button", { name: "Cancel" }).click()
  // Esc on the full page goes back.
  await page.goto(base + "/messages", { waitUntil: "networkidle" })
  await page.goto(base + `/messages/${held.id}`, { waitUntil: "networkidle" })
  await page.keyboard.press("Escape")
  await page.waitForURL(/\/messages$/)

  // The sidebar collapsed to icons.
  await page.goto(base + "/", { waitUntil: "networkidle" })
  await page.keyboard.press("Control+b")
  await page.waitForTimeout(400)
  await shot("sidebar-collapsed")
  await page.keyboard.press("Control+b")

  // Company context: the unsaved-changes guard, a save and a reset through
  // the UI; the value from before is put back afterwards.
  {
    const before = await api("/api/context")
    await page.goto(base + "/policy/context", { waitUntil: "networkidle" })
    const name = page.locator("#ctx-name")
    await name.fill(before.context.name + " (edited)")
    await page.getByRole("link", { name: "Verdicts", exact: true }).click()
    await page.getByRole("alertdialog").waitFor()
    await page.waitForTimeout(300)
    await shot("context-unsaved")
    await page.getByRole("button", { name: "Cancel" }).click()
    const [put] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/context") && r.request().method() === "PUT"),
      page.getByRole("button", { name: "Save" }).click(),
    ])
    await page.getByRole("status").filter({ hasText: "Done" }).first().waitFor()
    console.log(`[${theme}] context save: HTTP ${put.status()}, source ${(await put.json()).source}`)
    await page.getByRole("button", { name: "Reset to configuration file" }).click()
    await page.getByRole("alertdialog").waitFor()
    await page.waitForTimeout(300)
    await shot("context-reset-confirm")
    const [del] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/api/context") && r.request().method() === "DELETE"),
      page.getByRole("alertdialog").getByRole("button", { name: "Reset" }).click(),
    ])
    await page.getByText("from the configuration file").waitFor()
    console.log(`[${theme}] context reset: HTTP ${del.status()}, source ${(await del.json()).source}`)
    if (before.source === "edited") {
      const r = await fetch(base + "/api/context", {
        method: "PUT",
        headers: { "Content-Type": "application/json", "X-Requested-With": "screenshots" },
        body: JSON.stringify(before.context),
      })
      if (!r.ok) problems.push(`[${theme}] could not restore the company context: HTTP ${r.status}`)
    }
  }

  if (theme === "light" && process.env.SCALEMAIL_ACTIONS === "1") {
    const heldNow = (await api("/api/messages?state=held&limit=2")).items
    // Release: no mail server listens on the reinject address here, so the
    // gateway answers 502 and the message stays held; the UI must show the error.
    await page.goto(base + `/messages/${heldNow[0].id}`, { waitUntil: "networkidle" })
    await page.getByRole("button", { name: "Release" }).click()
    const [rel] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/release")),
      page.getByRole("alertdialog").getByRole("button", { name: "Release" }).click(),
    ])
    await page.getByRole("alert").first().waitFor()
    console.log(`release: HTTP ${rel.status()} -> toast "${await page.getByRole("alert").first().innerText()}"`)
    await shot("release-error")
    // Delete from the quarantine page with the bulk action.
    await page.goto(base + "/quarantine", { waitUntil: "networkidle" })
    await page.getByRole("checkbox", { name: "Select message" }).nth(1).click()
    await page.getByRole("button", { name: "Delete" }).click()
    const [del] = await Promise.all([
      page.waitForResponse((r) => r.request().method() === "DELETE"),
      page.getByRole("alertdialog").getByRole("button", { name: "Delete" }).click(),
    ])
    // The sidebar's gateway status is an <output> (role status) too, so pick the toast by its title.
    const toast = page.getByRole("status").filter({ hasText: "Done" }).first()
    await toast.waitFor()
    console.log(`delete: HTTP ${del.status()} -> toast "${await toast.innerText()}"`)
  }
  await ctx.close()
}

await browser.close()
// 502 from the deliberate failed release is expected; everything else is a problem.
const real = problems.filter((p) => !/status of 502/.test(p))
console.log(`screenshots in ${out}`)
console.log(real.length ? `PROBLEMS:\n${real.join("\n")}` : "no CSP violations, console errors or page errors")
process.exitCode = real.length ? 1 : 0
