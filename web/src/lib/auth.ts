import i18n from "@/i18n"

/** Where to go after signing in: a path of this console, never another site. */
export function safeNext(v: string | null): string {
  if (!v || !v.startsWith("/") || v.startsWith("//") || v.startsWith("/\\") || v.startsWith("/login")) return "/"
  return v
}

/** The server's message for a refused change, as a sentence. Shown as the server wrote it. */
export function errorText(e: unknown): string {
  const s = e instanceof Error ? e.message : String(e)
  return s.charAt(0).toUpperCase() + s.slice(1)
}

/** Client-side check of a new password; the server applies the same rules. */
export function passwordProblem(name: string, password: string, repeat: string): string | undefined {
  if (!password) return undefined
  const n = Array.from(password).length
  if (n < 12) return i18n.t("password.tooShort")
  if (n > 256) return i18n.t("password.tooLong")
  if (password.trim().toLowerCase() === name.toLowerCase()) return i18n.t("password.isName")
  if (repeat && repeat !== password) return i18n.t("password.mismatch")
  return undefined
}
