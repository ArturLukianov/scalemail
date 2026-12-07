import type { AuditAction, Role } from "@/api/client"

export const ROLE_LABEL: Record<Role, string> = { admin: "Administrator", operator: "Operator", observer: "Observer" }

export const ACTION_LABEL: Record<AuditAction, string> = {
  login: "Sign in",
  logout: "Sign out",
  "password.change": "Password change",
  "message.release": "Message release",
  "message.delete": "Message delete",
  "context.update": "Context update",
  "context.reset": "Context reset",
  "user.create": "User create",
  "user.role": "Role change",
  "user.disable": "User disable",
  "user.enable": "User enable",
  "user.password": "Password reset",
  "user.delete": "User delete",
  "blocklist.add": "Blocklist add",
  "blocklist.update": "Blocklist change",
  "blocklist.delete": "Blocklist delete",
}

/** Where to go after signing in: a path of this console, never another site. */
export function safeNext(v: string | null): string {
  if (!v || !v.startsWith("/") || v.startsWith("//") || v.startsWith("/\\") || v.startsWith("/login")) return "/"
  return v
}

/** The server's message for a refused change, as a sentence. */
export function errorText(e: unknown): string {
  const s = e instanceof Error ? e.message : String(e)
  return s.charAt(0).toUpperCase() + s.slice(1)
}

/** Client-side check of a new password; the server applies the same rules. */
export function passwordProblem(name: string, password: string, repeat: string): string | undefined {
  if (!password) return undefined
  const n = Array.from(password).length
  if (n < 12) return "At least 12 characters"
  if (n > 256) return "At most 256 characters"
  if (password.trim().toLowerCase() === name.toLowerCase()) return "Must not be the user name"
  if (repeat && repeat !== password) return "Passwords do not match"
  return undefined
}
