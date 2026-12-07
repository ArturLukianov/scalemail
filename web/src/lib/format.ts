import i18n, { currentLang } from "@/i18n"

// Dates and numbers follow the console's language (Intl with the active
// locale). Formatters are built once per language and option set.

const cache = new Map<string, Intl.DateTimeFormat | Intl.NumberFormat | Intl.RelativeTimeFormat>()

function cached<T extends Intl.DateTimeFormat | Intl.NumberFormat | Intl.RelativeTimeFormat>(
  name: string,
  make: (lang: string) => T
): T {
  const key = `${currentLang()}/${name}`
  let f = cache.get(key) as T | undefined
  if (!f) {
    f = make(currentLang())
    cache.set(key, f)
  }
  return f
}

const dateTime = () =>
  cached(
    "datetime",
    (l) =>
      new Intl.DateTimeFormat(l, {
        year: "numeric",
        month: "2-digit",
        day: "2-digit",
        hour: "2-digit",
        minute: "2-digit",
        second: "2-digit",
        hour12: false,
      })
  )
const shortTime = () =>
  cached(
    "short",
    (l) => new Intl.DateTimeFormat(l, { month: "short", day: "numeric", hour: "2-digit", minute: "2-digit", hour12: false })
  )
const relative = () => cached("relative", (l) => new Intl.RelativeTimeFormat(l, { numeric: "auto" }))
const integer = () => cached("int", (l) => new Intl.NumberFormat(l))

/** A number with exactly `digits` fraction digits, in the active locale. */
export function fmtFixed(n: number, digits: number): string {
  return cached(
    `fixed${digits}`,
    (l) => new Intl.NumberFormat(l, { minimumFractionDigits: digits, maximumFractionDigits: digits })
  ).format(n)
}

/** A share as a percentage with one decimal ("12.5%"). */
export function fmtPct(part: number, total: number): string {
  return `${fmtFixed(total ? (part / total) * 100 : 0, 1)}%`
}

/** A date or time with the given Intl options, for chart axes. */
export function fmtDate(iso: string, options: Intl.DateTimeFormatOptions): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString(currentLang(), options)
}

export function fmtDateTime(iso?: string): string {
  if (!iso) return "-"
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : dateTime().format(d)
}

export function fmtShortTime(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : shortTime().format(d)
}

export function fmtRelative(iso?: string, now = Date.now()): string {
  if (!iso) return i18n.t("common.never")
  const t = new Date(iso).getTime()
  if (Number.isNaN(t)) return iso
  const s = Math.round((t - now) / 1000)
  const abs = Math.abs(s)
  const rel = relative()
  if (abs < 60) return rel.format(s, "second")
  if (abs < 3600) return rel.format(Math.round(s / 60), "minute")
  if (abs < 86400) return rel.format(Math.round(s / 3600), "hour")
  return rel.format(Math.round(s / 86400), "day")
}

export function fmtInt(n?: number): string {
  return n === undefined || n === null ? "-" : integer().format(n)
}

export function fmtMs(ms?: number): string {
  if (ms === undefined || ms === null) return "-"
  if (ms < 1) return i18n.t("unit.ms", { value: fmtFixed(ms, 2) })
  if (ms < 1000) return i18n.t("unit.ms", { value: ms < 10 ? fmtFixed(ms, 1) : fmtFixed(Math.round(ms), 0) })
  return i18n.t("unit.s", { value: fmtFixed(ms / 1000, ms < 10_000 ? 2 : 1) })
}

export function fmtUsd(v?: number): string {
  if (v === undefined || v === null) return "-"
  const digits = v === 0 ? 0 : v < 0.01 ? 4 : 2
  return cached(
    `usd${digits}`,
    (l) =>
      new Intl.NumberFormat(l, {
        style: "currency",
        currency: "USD",
        minimumFractionDigits: digits,
        maximumFractionDigits: digits,
      })
  ).format(v)
}

export function fmtBytes(n?: number): string {
  if (n === undefined || n === null) return "-"
  if (n < 1024) return i18n.t("unit.bytes", { value: fmtInt(n) })
  if (n < 1024 * 1024) return i18n.t("unit.kib", { value: fmtFixed(n / 1024, 1) })
  return i18n.t("unit.mib", { value: fmtFixed(n / 1024 / 1024, 1) })
}

export interface ParsedAddress {
  name: string
  address: string
}

/**
 * Splits a From header ("Display Name" <user@host>) into what the user sees
 * and the address behind it. Tolerant: whatever cannot be parsed ends up in
 * name, and nothing here is ever interpreted as markup.
 */
export function parseAddress(raw?: string): ParsedAddress {
  const s = (raw ?? "").trim()
  if (!s) return { name: "", address: "" }
  if (s.endsWith(">")) {
    const lt = s.lastIndexOf("<")
    if (lt >= 0) {
      let name = s.slice(0, lt).trim()
      if (name.length >= 2 && name.startsWith('"') && name.endsWith('"')) {
        name = name.slice(1, -1).replace(/\\(.)/g, "$1")
      }
      return { name, address: s.slice(lt + 1, -1).trim() }
    }
  }
  if (/^[^\s@]+@[^\s@]+$/.test(s)) return { name: "", address: s }
  return { name: s, address: "" }
}

export function domainOf(address: string): string {
  const at = address.lastIndexOf("@")
  return at < 0 ? "" : address.slice(at + 1).toLowerCase()
}
