// Drives the console as served by a running gateway (not the Vite dev
// server, so the real Content-Security-Policy applies), records CSP
// violations and console errors, and writes screenshots of every page in
// light and dark theme to docs/screenshots/.
//
//   MAILGATE_URL=http://127.0.0.1:18080 pnpm screenshots
//
// The gateway should hold seed data (gateway -seed 300). With
// MAILGATE_ACTIONS=1 it also releases and deletes one held message each.
import { mkdirSync } from "node:fs"
import path from "node:path"
import { chromium } from "@playwright/test"

const base = process.env.MAILGATE_URL ?? "http://127.0.0.1:8080"
const out = path.resolve(import.meta.dirname, "../../docs/screenshots")
mkdirSync(out, { recursive: true })

const api = async (p) => (await fetch(base + p)).json()
const hostile = (await api("/api/messages?q=script&limit=1")).items[0]
const held = (await api("/api/messages?state=held&limit=1")).items[0]
if (!hostile || !held) throw new Error("no seed data: run gateway -seed 300 first")

const pages = [
  ["overview", "/"],
  ["messages", "/messages"],
  ["messages-filtered", "/messages?disposition=quarantine&min_score=10"],
  ["message-hostile", `/messages/${hostile.id}`],
  ["message-held", `/messages/${held.id}`],
  ["quarantine", "/quarantine"],
  ["rules", "/rules"],
  ["plugins", "/plugins"],
  ["feeds", "/feeds"],
  ["policy", "/policy"],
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

  for (const [name, url] of pages) {
    await page.goto(base + url, { waitUntil: "networkidle" })
    await page.waitForTimeout(400)
    if (name === "message-hostile") {
      const scripts = await page.locator("main script, main img").count()
      if (scripts) problems.push(`[${theme}] hostile message produced ${scripts} script/img elements`)
      if (await page.evaluate(() => window.__pwned)) problems.push(`[${theme}] hostile markup executed`)
    }
    await page.screenshot({ path: path.join(out, `${name}-${theme}.png`), fullPage: name.startsWith("message-") })
  }

  // Keyboard: j, j, Enter opens the second row, Esc comes back.
  await page.goto(base + "/messages", { waitUntil: "networkidle" })
  await page.keyboard.press("j")
  await page.keyboard.press("j")
  await page.keyboard.press("Enter")
  await page.waitForURL(/\/messages\/.+/)
  await page.keyboard.press("Escape")
  await page.waitForURL(/\/messages$/)

  // Confirmation dialog, screenshot only (cancelled).
  await page.goto(base + `/messages/${held.id}`, { waitUntil: "networkidle" })
  await page.getByRole("button", { name: "Delete" }).click()
  await page.getByRole("alertdialog").waitFor()
  await page.waitForTimeout(300)
  await page.screenshot({ path: path.join(out, `confirm-delete-${theme}.png`) })
  await page.getByRole("button", { name: "Cancel" }).click()

  // The sidebar collapsed to icons.
  await page.goto(base + "/", { waitUntil: "networkidle" })
  await page.keyboard.press("Control+b")
  await page.waitForTimeout(400)
  await page.screenshot({ path: path.join(out, `sidebar-collapsed-${theme}.png`) })

  if (theme === "light" && process.env.MAILGATE_ACTIONS === "1") {
    const heldNow = (await api("/api/messages?state=held&limit=2")).items
    // Release: the lab mail server is not running here, so the gateway
    // answers 502 and the message stays held; the UI must show the error.
    await page.goto(base + `/messages/${heldNow[0].id}`, { waitUntil: "networkidle" })
    await page.getByRole("button", { name: "Release" }).click()
    const [rel] = await Promise.all([
      page.waitForResponse((r) => r.url().endsWith("/release")),
      page.getByRole("alertdialog").getByRole("button", { name: "Release" }).click(),
    ])
    await page.getByRole("alert").first().waitFor()
    console.log(`release: HTTP ${rel.status()} -> toast "${await page.getByRole("alert").first().innerText()}"`)
    await page.screenshot({ path: path.join(out, `release-error-${theme}.png`) })
    // Delete from the quarantine page with the bulk action.
    await page.goto(base + "/quarantine", { waitUntil: "networkidle" })
    await page.getByRole("checkbox", { name: "Select message" }).nth(1).click()
    await page.getByRole("button", { name: "Delete" }).click()
    const [del] = await Promise.all([
      page.waitForResponse((r) => r.request().method() === "DELETE"),
      page.getByRole("alertdialog").getByRole("button", { name: "Delete" }).click(),
    ])
    await page.getByRole("status").first().waitFor()
    console.log(`delete: HTTP ${del.status()} -> toast "${await page.getByRole("status").first().innerText()}"`)
  }
  await ctx.close()
}

await browser.close()
// 502 from the deliberate failed release is expected; everything else is a problem.
const real = problems.filter((p) => !/status of 502/.test(p))
console.log(`screenshots in ${out}`)
console.log(real.length ? `PROBLEMS:\n${real.join("\n")}` : "no CSP violations, console errors or page errors")
process.exitCode = real.length ? 1 : 0
