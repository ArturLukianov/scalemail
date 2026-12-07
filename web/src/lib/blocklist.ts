import type { BlocklistKind } from "@/api/client"

export const EXPIRY_OPTIONS = [
  { value: "never", label: "Never" },
  { value: "1", label: "1 day" },
  { value: "7", label: "7 days" },
  { value: "30", label: "30 days" },
  { value: "90", label: "90 days" },
] as const
export type Expiry = (typeof EXPIRY_OPTIONS)[number]["value"]

/** The expiry time for a choice, or undefined for never. */
export function expiryTime(e: Expiry, now = Date.now()): string | undefined {
  return e === "never" ? undefined : new Date(now + Number(e) * 86_400_000).toISOString()
}

/** The kind the server gives a value: an address when it has an "@" after the first character. */
export function guessKind(v: string): BlocklistKind {
  return v.trim().replace(/^[<]+/, "").lastIndexOf("@") > 0 ? "address" : "domain"
}

/** Entry IDs from the blocklist.entries annotation (set only by the built-in plugin), digits only. */
export function entryIds(annotation?: string): string[] {
  return (annotation ?? "")
    .split(",")
    .filter((s) => /^\d{1,10}$/.test(s))
    .slice(0, 5)
}
