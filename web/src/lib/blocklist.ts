import type { BlocklistKind } from "@/api/client"

/** Expiry choices: never, or a number of days from now. */
export const EXPIRY_OPTIONS = ["never", "1", "7", "30", "90"] as const
export type Expiry = (typeof EXPIRY_OPTIONS)[number]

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
