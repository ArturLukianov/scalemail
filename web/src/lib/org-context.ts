import type { Schemas } from "@/api/client"

export type OrgContext = Schemas["OrgContext"]
export type ContextLimits = Schemas["ContextLimits"]

/** One thing wrong with a field; field paths are the server's (people[2].address). */
export interface Problem {
  field: string
  message: string
}

// Mirrors internal/orgctx: the server checks again and has the last word.

const CONTROL = /[\p{Cc}\p{Cf}]/gu

/** Drops control and formatting characters (bidi overrides, zero-width), keeping line breaks and tabs. */
export function cleanText(s: string): string {
  return s.replace(/\r\n?/g, "\n").replace(CONTROL, (c) => (c === "\n" || c === "\t" ? c : ""))
}

/** A single-line field: whitespace runs become one space. */
export function cleanLine(s: string): string {
  return cleanText(s).split(/\s+/u).filter(Boolean).join(" ")
}

/** A multi-line field: trailing spaces and repeated blank lines go. */
export function cleanMultiline(s: string): string {
  const out: string[] = []
  for (const raw of cleanText(s).split("\n")) {
    const l = raw.replace(/\s+$/u, "")
    if (l === "" && out.length > 0 && out[out.length - 1] === "") continue
    out.push(l)
  }
  return out.join("\n").trim()
}

const runes = (s: string) => Array.from(s).length

/** Validates a domain name; returns the problem or null. */
export function domainProblem(input: string, maxBytes = 253): string | null {
  const d = input.trim().toLowerCase().replace(/\.$/, "")
  if (!d) return "is empty"
  if (/^\[?[0-9a-f:.]+\]?$/.test(d) && (/^\d+(\.\d+){3}$/.test(d) || d.includes(":"))) {
    return "is an IP address, not a domain name"
  }
  if (/[/:@\s]/.test(d)) return "is not a domain name (give only the name, without scheme, path or address)"
  if (/\.\d+$/.test(d)) return "has a numeric top-level label"
  let ascii: string
  try {
    ascii = new URL(`http://${d}/`).hostname
  } catch {
    return "is not a valid domain name"
  }
  if (ascii.length > maxBytes) return `is longer than ${maxBytes} bytes`
  const labels = ascii.split(".")
  if (labels.length < 2) return "needs at least two labels (example.com)"
  for (const l of labels) {
    if (!/^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/.test(l)) return "is not a valid domain name"
  }
  return null
}

const LOCAL = /^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$/

export function addressProblem(input: string, maxBytes = 254): string | null {
  const s = input.trim()
  if (!s) return null
  if (s.length > maxBytes) return `longer than ${maxBytes} bytes`
  const at = s.lastIndexOf("@")
  if (at < 1 || at > 64 || !LOCAL.test(s.slice(0, at))) {
    return "is not an e-mail address (local@domain, without a display name)"
  }
  const dp = domainProblem(s.slice(at + 1))
  return dp ? `domain ${dp}` : null
}

const emptyPerson = (p: OrgContext["people"][number]) => !p.name && !p.address && !p.role
const emptyPartner = (p: OrgContext["partners"][number]) => !p.name && !p.domains.length
const emptyService = (s: OrgContext["services"][number]) => !s.name && !s.note && !s.domains.length
const emptyProcedure = (p: OrgContext["procedures"][number]) => !p.topic && !p.text

/**
 * The value cleaned as the server cleans it, rows kept in place so that the
 * server's field paths (people[2].address) point at the same rows. The
 * server drops blank rows; an empty domain list gets the local domains.
 */
export function clean(c: OrgContext): OrgContext {
  const domains = (list: string[]) => list.map((d) => d.trim().toLowerCase().replace(/\.$/, "")).filter(Boolean)
  return {
    name: cleanLine(c.name),
    domains: domains(c.domains),
    people: c.people.map((p) => ({ name: cleanLine(p.name), address: cleanText(p.address).trim(), role: cleanLine(p.role) })),
    partners: c.partners.map((p) => ({ name: cleanLine(p.name), domains: domains(p.domains) })),
    services: c.services.map((s) => ({ name: cleanLine(s.name), domains: domains(s.domains), note: cleanLine(s.note) })),
    procedures: c.procedures.map((p) => ({ topic: cleanLine(p.topic), text: cleanMultiline(p.text) })),
    notes: cleanMultiline(c.notes),
    trusted_domains: domains(c.trusted_domains),
  }
}

/** The cleaned value without blank rows: what the server stores. */
export function prune(c: OrgContext): OrgContext {
  const v = clean(c)
  return {
    ...v,
    people: v.people.filter((p) => !emptyPerson(p)),
    partners: v.partners.filter((p) => !emptyPartner(p)),
    services: v.services.filter((s) => !emptyService(s)),
    procedures: v.procedures.filter((p) => !emptyProcedure(p)),
  }
}

/** Checks a value against the server's limits; field paths follow the rows of c. */
export function validate(draft: OrgContext, lim: ContextLimits): Problem[] {
  const c = clean(draft)
  const out: Problem[] = []
  const fail = (field: string, message: string) => out.push({ field, message })
  const len = (field: string, s: string, max: number) => {
    const n = runes(s)
    if (n > max) fail(field, `${n} characters, at most ${max}`)
  }
  const domains = (field: string, list: string[], max: number) => {
    list.forEach((d, i) => {
      const p = domainProblem(d, lim.domain_bytes)
      if (p) fail(`${field}[${i}]`, `"${d}" ${p}`)
    })
    if (list.length > max) fail(field, `at most ${max} domains`)
  }
  len("name", c.name, lim.name_runes)
  domains("domains", c.domains, lim.domains)
  c.people.forEach((p, i) => {
    if (emptyPerson(p)) return
    const f = `people[${i}]`
    len(`${f}.name`, p.name, lim.entry_name_runes)
    const ap = addressProblem(p.address, lim.address_bytes)
    if (ap) fail(`${f}.address`, `"${p.address}" ${ap}`)
    len(`${f}.role`, p.role, lim.role_runes)
    if (!p.name) fail(`${f}.name`, "a person needs a name")
  })
  const kept = prune(draft)
  if (kept.people.length > lim.people) fail("people", `at most ${lim.people} people`)
  c.partners.forEach((p, i) => {
    if (emptyPartner(p)) return
    const f = `partners[${i}]`
    len(`${f}.name`, p.name, lim.entry_name_runes)
    domains(`${f}.domains`, p.domains, lim.entry_domains)
    if (!p.name) fail(`${f}.name`, "a partner needs a name")
    if (!p.domains.length) fail(`${f}.domains`, "a partner needs at least one domain")
  })
  if (kept.partners.length > lim.partners) fail("partners", `at most ${lim.partners} partners`)
  c.services.forEach((s, i) => {
    if (emptyService(s)) return
    const f = `services[${i}]`
    len(`${f}.name`, s.name, lim.entry_name_runes)
    domains(`${f}.domains`, s.domains, lim.entry_domains)
    len(`${f}.note`, s.note, lim.note_runes)
    if (!s.name) fail(`${f}.name`, "a service needs a name")
    if (!s.domains.length) fail(`${f}.domains`, "a service needs at least one domain")
  })
  if (kept.services.length > lim.services) fail("services", `at most ${lim.services} services`)
  c.procedures.forEach((p, i) => {
    if (emptyProcedure(p)) return
    const f = `procedures[${i}]`
    len(`${f}.topic`, p.topic, lim.topic_runes)
    len(`${f}.text`, p.text, lim.procedure_runes)
    if (!p.topic) fail(`${f}.topic`, "a procedure needs a topic")
    if (!p.text) fail(`${f}.text`, "a procedure needs a text")
  })
  if (kept.procedures.length > lim.procedures) fail("procedures", `at most ${lim.procedures} procedures`)
  len("notes", c.notes, lim.notes_runes)
  domains("trusted_domains", c.trusted_domains, lim.trusted_domains)
  if (!out.length) {
    const bytes = new TextEncoder().encode(JSON.stringify(kept)).length
    if (bytes > lim.max_bytes) fail("context", `${bytes} bytes in all, at most ${lim.max_bytes}`)
  }
  return out
}

/** Same content, for the Save button. */
export function sameContext(a: OrgContext, b: OrgContext): boolean {
  return JSON.stringify(prune(a)) === JSON.stringify(prune(b))
}

export const EMPTY_CONTEXT: OrgContext = {
  name: "",
  domains: [],
  people: [],
  partners: [],
  services: [],
  procedures: [],
  notes: "",
  trusted_domains: [],
}
