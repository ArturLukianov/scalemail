import * as React from "react"

import { DISPOSITIONS, type Direction, type Disposition, type MessageQuery, type QuarantineState } from "@/api/client"
import { useParam } from "@/hooks/use-param"

// The message list filter shared by the Messages and Quarantine pages. It
// lives in the URL so that links (a rule's messages, an overview line) and
// reloads keep it.

export type MessageFilter = Omit<MessageQuery, "cursor" | "limit">

/** Quarantine states a list can be limited to; the Quarantine page shows held mail by default. */
export const HELD_STATES: QuarantineState[] = ["held", "released", "deleted"]

export type MessageFilterMode = "messages" | "quarantine"

const KEYS: Record<MessageFilterMode, readonly string[]> = {
  messages: ["q", "disposition", "direction", "rule", "min_score", "trap"],
  quarantine: ["q", "state", "direction", "rule", "min_score"],
}

export function useMessageFilter(mode: MessageFilterMode = "messages") {
  const [params, set] = useParam()
  const filter: MessageFilter = {}
  if (mode === "messages") {
    const disp = params.get("disposition")
    if (disp && (DISPOSITIONS as string[]).includes(disp)) filter.disposition = disp as Disposition
  } else {
    const st = params.get("state")
    filter.state = st && (HELD_STATES as string[]).includes(st) ? (st as QuarantineState) : "held"
  }
  const dir = params.get("direction")
  if (dir === "inbound" || dir === "outbound") filter.direction = dir as Direction
  const rule = params.get("rule")
  if (rule) filter.rule = rule
  const q = params.get("q")
  if (q) filter.q = q
  if (mode === "messages" && params.get("trap") === "true") filter.trap = true
  const min = params.get("min_score")
  if (min && /^-?\d+$/.test(min)) filter.min_score = Number(min)
  const keys = KEYS[mode]
  // On the Quarantine page "held" is the default, not a filter to reset.
  const active = keys.filter((k) => params.get(k) && !(k === "state" && params.get(k) === "held")).length
  const reset = React.useCallback(() => set(Object.fromEntries(keys.map((k) => [k, undefined]))), [set, keys])
  return { filter, params, set, active, reset }
}

