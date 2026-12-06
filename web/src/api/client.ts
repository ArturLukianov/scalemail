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
export type Disposition = Schemas["Disposition"]
export type Direction = Schemas["Direction"]
export type Severity = Schemas["Severity"]
export type QuarantineState = Schemas["QuarantineState"]
export type MessageQuery = NonNullable<paths["/messages"]["get"]["parameters"]["query"]>

export const DISPOSITIONS: Disposition[] = ["accept", "tag", "quarantine", "reject", "tempfail"]
export const SEVERITIES: Severity[] = ["info", "notice", "warning", "error", "critical"]
export const WINDOWS = ["1h", "24h", "7d", "30d"] as const
export type Window = (typeof WINDOWS)[number]

/** An API answer other than 2xx, with the server's error text. */
export class ApiError extends Error {
  readonly status: number
  constructor(status: number, message: string) {
    super(message)
    this.name = "ApiError"
    this.status = status
  }
}

export const api = createClient<paths>({
  baseUrl: "/api",
  // Looked up per request so tests can replace the global fetch.
  fetch: (req) => globalThis.fetch(req),
  // The gateway refuses POST and DELETE without this header (CSRF guard);
  // it is harmless on GET.
  headers: { "X-Requested-With": "mailgate-ui" },
  credentials: "same-origin",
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
    throw new ApiError(response.status, msg)
  }
  return data as T
}
