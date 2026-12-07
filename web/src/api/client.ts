import createClient from "openapi-fetch"

import type { components, paths } from "./schema"

export type Schemas = components["schemas"]
export type MessageSummary = Schemas["MessageSummary"]
export type MessageDetail = Schemas["MessageDetail"]
export type Finding = Schemas["Finding"]
export type Artifact = Schemas["Artifact"]
export type PluginRun = Schemas["PluginRun"]
export type Overview = Schemas["Overview"]
export type PluginStats = Schemas["PluginStats"]
export type Rule = Schemas["Rule"]
export type Feed = Schemas["Feed"]
export type PolicyView = Schemas["PolicyView"]
export type ContextState = Schemas["ContextState"]
export type Disposition = Schemas["Disposition"]
export type Direction = Schemas["Direction"]
export type Severity = Schemas["Severity"]
export type QuarantineState = Schemas["QuarantineState"]
export type MessageQuery = NonNullable<paths["/messages"]["get"]["parameters"]["query"]>
export type Me = Schemas["Me"]
export type Role = Schemas["Role"]
export type User = Schemas["User"]
export type AuditEntry = Schemas["AuditEntry"]
export type AuditAction = Schemas["AuditAction"]
export type Campaign = Schemas["Campaign"]
export type CampaignDetail = Schemas["CampaignDetail"]
export type Technique = Campaign["techniques"][number]
export type Problems = Schemas["Problems"]
export type AuditQuery = NonNullable<paths["/audit"]["get"]["parameters"]["query"]>
export type BlocklistEntry = Schemas["BlocklistEntry"]
export type BlocklistKind = Schemas["BlocklistKind"]
export type BlocklistMatchAction = Schemas["BlocklistAction"]
export type BlocklistQuery = NonNullable<paths["/blocklist"]["get"]["parameters"]["query"]>
export type PostureStatus = Schemas["PostureStatus"]
export type PostureFamily = Schemas["PostureFamily"]
export type PostureOverview = Schemas["PostureOverview"]
export type PostureDomain = Schemas["PostureDomain"]
export type PostureCheck = Schemas["PostureCheck"]
export type PostureCert = Schemas["PostureCert"]
export type PostureFamilyTile = Schemas["PostureFamilyTile"]
export type PostureReports = Schemas["PostureReports"]
export type PostureReport = Schemas["PostureReport"]
export type PostureRecord = Schemas["PostureRecord"]
export type PostureProblem = Schemas["PostureProblem"]

export const ROLES: Role[] = ["admin", "operator", "observer"]
export const AUDIT_ACTIONS: AuditAction[] = [
  "login",
  "logout",
  "password.change",
  "message.release",
  "message.delete",
  "context.update",
  "context.reset",
  "user.create",
  "user.role",
  "user.disable",
  "user.enable",
  "user.password",
  "user.delete",
  "blocklist.add",
  "blocklist.update",
  "blocklist.delete",
  "posture.check",
]

export const DISPOSITIONS: Disposition[] = ["accept", "tag", "quarantine", "reject", "tempfail"]
export const SEVERITIES: Severity[] = ["info", "notice", "warning", "error", "critical"]
export const WINDOWS = ["1h", "24h", "7d", "30d"] as const
export const POSTURE_FAMILIES: PostureFamily[] = ["spf", "dkim", "dmarc", "mx", "tls", "mta_sts", "tls_rpt", "dnssec", "ptr", "dnsbl"]
/** Worst first. */
export const POSTURE_STATUSES: PostureStatus[] = ["fail", "warn", "unknown", "info", "ok"]
export const POSTURE_WINDOWS = ["7d", "30d", "90d"] as const
export type PostureWindow = (typeof POSTURE_WINDOWS)[number]
export type Window = (typeof WINDOWS)[number]

/** One field the server refused, from a 400 answer with problems. */
export interface FieldProblem {
  field: string
  message: string
}

/** An API answer other than 2xx, with the server's error text. */
export class ApiError extends Error {
  readonly status: number
  readonly problems: FieldProblem[]
  /** The JSON answer, for fields besides the message (needs_force, entry_id). */
  readonly body?: Record<string, unknown>
  constructor(status: number, message: string, problems: FieldProblem[] = [], body?: Record<string, unknown>) {
    super(message)
    this.name = "ApiError"
    this.status = status
    this.problems = problems
    this.body = body
  }
}

function problemsOf(error: unknown): FieldProblem[] {
  if (!error || typeof error !== "object" || !("problems" in error) || !Array.isArray(error.problems)) return []
  return error.problems.filter(
    (p): p is FieldProblem =>
      !!p && typeof p === "object" && typeof p.field === "string" && typeof p.message === "string"
  )
}

export const api = createClient<paths>({
  baseUrl: "/api",
  // Looked up per request so tests can replace the global fetch.
  fetch: (req) => globalThis.fetch(req),
  // The gateway refuses POST, PUT and DELETE without this header (CSRF guard);
  // it is harmless on GET.
  headers: { "X-Requested-With": "scalemail-ui" },
  credentials: "same-origin",
})

let onUnauthorized: (() => void) | undefined

/** Sets what happens when the session is gone (any 401 but a failed login). */
export function setUnauthorizedHandler(fn: (() => void) | undefined) {
  onUnauthorized = fn
}

api.use({
  onResponse({ request, response }) {
    if (response.status === 401 && !new URL(request.url).pathname.endsWith("/auth/login")) onUnauthorized?.()
    return undefined
  },
})

/** Unwraps an openapi-fetch result, turning errors into ApiError. */
export async function unwrap<T>(
  p: Promise<{ data?: T; error?: unknown; response: Response }>
): Promise<T> {
  const { data, error, response } = await p
  if (!response.ok) {
    let msg = response.statusText || `HTTP ${response.status}`
    if (error && typeof error === "object" && "error" in error && typeof error.error === "string") {
      msg = error.error
    }
    const body = error && typeof error === "object" ? (error as Record<string, unknown>) : undefined
    throw new ApiError(response.status, msg, problemsOf(error), body)
  }
  return data as T
}
