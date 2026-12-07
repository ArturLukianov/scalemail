import type * as React from "react"
import {
  ArrowLeftRightIcon,
  CircleCheckIcon,
  CircleHelpIcon,
  CircleXIcon,
  ClipboardListIcon,
  FileLockIcon,
  FingerprintIcon,
  InfoIcon,
  KeyRoundIcon,
  LockIcon,
  SendIcon,
  ServerIcon,
  ShieldBanIcon,
  ShieldCheckIcon,
  TriangleAlertIcon,
} from "lucide-react"

import type { PostureFamily, PostureStatus } from "@/api/client"
import i18n, { currentLang } from "@/i18n"
import { TONE_FILL, type Tone } from "@/lib/tones"

type Icon = React.ComponentType<{ className?: string }>

export const STATUS_TONE: Record<PostureStatus, Tone> = {
  ok: "green",
  info: "blue",
  warn: "amber",
  fail: "red",
  unknown: "gray",
}

export const STATUS_ICON: Record<PostureStatus, Icon> = {
  ok: CircleCheckIcon,
  info: InfoIcon,
  warn: TriangleAlertIcon,
  fail: CircleXIcon,
  unknown: CircleHelpIcon,
}

export const FAMILY_ICON: Record<PostureFamily, Icon> = {
  spf: SendIcon,
  dkim: KeyRoundIcon,
  dmarc: ShieldCheckIcon,
  mx: ServerIcon,
  tls: LockIcon,
  mta_sts: FileLockIcon,
  tls_rpt: ClipboardListIcon,
  dnssec: FingerprintIcon,
  ptr: ArrowLeftRightIcon,
  dnsbl: ShieldBanIcon,
}

/** The solid fill of a status: dots and timeline cells. */
export function statusFill(value: string): string {
  return TONE_FILL[STATUS_TONE[(value in STATUS_TONE ? value : "unknown") as PostureStatus]]
}

const RANK: Record<string, number> = { fail: 4, warn: 3, unknown: 2, info: 1, ok: 0 }

/** Worse statuses rank higher. */
export function statusRank(s: string): number {
  return RANK[s] ?? 2
}

export function isProblem(s: string): boolean {
  return s === "warn" || s === "fail"
}

/** The check's key, as the server writes it in changes: family/name/target. */
export function checkKey(c: { family: string; name: string; target: string }): string {
  return `${c.family}/${c.name}/${c.target}`
}

function template(path: string): string | undefined {
  for (const lang of [currentLang(), "en"]) {
    const v = i18n.getResource(lang, "translation", path)
    if (typeof v === "string") return v
  }
  return undefined
}

/**
 * A result or hint code in the console's language, with its parameters.
 * The substitution is plain text replacement (values from DNS and remote
 * servers are never read as templates); an unknown code is shown as it is.
 */
export function postureText(group: "result" | "hint", code: string, params?: Record<string, string>): string {
  if (!code) return ""
  // A code ending in a plural suffix ("dmarc.keep_one") is stored with a
  // hyphen ("keep-one"): the resources read x_one as a plural form.
  const tpl = template(`posture.${group}.${code.replace(/_(zero|one|two|few|many|other)$/, "-$1")}`)
  if (tpl === undefined) return code
  return tpl.replace(/\{\{\s*(\w+)\s*\}\}/g, (_, k: string) => params?.[k] ?? "")
}

/** A family label; unknown families as they are. */
export function familyLabel(f: string): string {
  return template(`posture.family.${f}`) ?? f
}

/** A sub-check name; unknown names as they are. */
export function checkLabel(name: string): string {
  return template(`posture.checkName.${name}`) ?? name
}
