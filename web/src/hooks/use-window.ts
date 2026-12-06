import { useSearchParams } from "react-router"

import { WINDOWS, type Window } from "@/api/client"

/** The statistics window (?since=), shared by the pages that have one. */
export function useWindow(): [Window, (w: Window) => void] {
  const [params, setParams] = useSearchParams()
  const raw = params.get("since")
  const w = (WINDOWS as readonly string[]).includes(raw ?? "") ? (raw as Window) : "24h"
  return [
    w,
    (n) =>
      setParams(
        (p) => {
          const q = new URLSearchParams(p)
          q.set("since", n)
          return q
        },
        { replace: true }
      ),
  ]
}
