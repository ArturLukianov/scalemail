import * as React from "react"
import { useSearchParams } from "react-router"

import { useHotkeys } from "@/hooks/use-hotkeys"

/** Reads and writes URL search parameters, replacing the history entry. */
export function useParam() {
  const [params, setParams] = useSearchParams()
  const set = React.useCallback(
    (changes: Record<string, string | undefined>) => {
      setParams(
        (p) => {
          const n = new URLSearchParams(p)
          for (const [k, v] of Object.entries(changes)) {
            if (v === undefined || v === "") n.delete(k)
            else n.set(k, v)
          }
          return n
        },
        { replace: true }
      )
    },
    [setParams]
  )
  return [params, set] as const
}

/** The item open in the side panel (?id=, or another key), with Esc to close it. */
export function useOpenItem(key = "id") {
  const [params, set] = useParam()
  const openId = params.get(key) ?? undefined
  const open = React.useCallback((id: string | undefined) => set({ [key]: id }), [set, key])
  useHotkeys({ Escape: () => openId && open(undefined) }, !!openId)
  return { openId, open }
}
