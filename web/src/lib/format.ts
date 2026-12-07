import type { Window } from "@/api/client"

const dateTime = new Intl.DateTimeFormat(undefined, {
  year: "numeric",
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  second: "2-digit",
  hour12: false,
})
const shortTime = new Intl.DateTimeFormat(undefined, {
  month: "short",
  day: "numeric",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
})
const relative = new Intl.RelativeTimeFormat(undefined, { numeric: "auto" })
const integer = new Intl.NumberFormat()

export function fmtDateTime(iso?: string): string {
  if (!iso) return "-"
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : dateTime.format(d)
}

export function fmtShortTime(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : shortTime.format(d)
}

export function fmtRelative(iso?: string, now = Date.now()): string {
  if (!iso) return "never"
  const t = new Date(iso).getTime()
  if (Number.isNaN(t)) return iso
  const s = Math.round((t - now) / 1000)
  const abs = Math.abs(s)
  if (abs < 60) return relative.format(s, "second")
  if (abs < 3600) return relative.format(Math.round(s / 60), "minute")
  if (abs < 86400) return relative.format(Math.round(s / 3600), "hour")
  return relative.format(Math.round(s / 86400), "day")
}

export function fmtInt(n?: number): string {
  return n === undefined || n === null ? "-" : integer.format(n)
}

export function fmtMs(ms?: number): string {
  if (ms === undefined || ms === null) return "-"
  if (ms < 1) return `${ms.toFixed(2)} ms`
  if (ms < 1000) return `${ms < 10 ? ms.toFixed(1) : Math.round(ms)} ms`
  return `${(ms / 1000).toFixed(ms < 10_000 ? 2 : 1)} s`
}

export function fmtUsd(v?: number): string {
  if (v === undefined || v === null) return "-"
  if (v === 0) return "$0"
  if (v < 0.01) return `$${v.toFixed(4)}`
  return `$${v.toFixed(2)}`
}

export function fmtBytes(n?: number): string {
  if (n === undefined || n === null) return "-"
  if (n < 1024) return `${n} B`
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`
  return `${(n / 1024 / 1024).toFixed(1)} MiB`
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

/** The window as a phrase for tile captions. */
export const WINDOW_TEXT: Record<Window, string> = {
  "1h": "last hour",
  "24h": "last 24 hours",
  "7d": "last 7 days",
  "30d": "last 30 days",
}
