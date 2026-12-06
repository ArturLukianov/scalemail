import * as React from "react"
import { useQueryClient } from "@tanstack/react-query"
import { ArchiveRestoreIcon, Trash2Icon } from "lucide-react"

import { api, unwrap } from "@/api/client"
import { Confirm } from "@/components/confirm"
import { MessagesTable } from "@/components/messages-table"
import { useToast } from "@/components/toast"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"

type Action = "release" | "delete"

export function QuarantinePage() {
  const [selected, setSelected] = React.useState<Set<string>>(new Set())
  const [confirm, setConfirm] = React.useState<Action | null>(null)
  const [busy, setBusy] = React.useState(false)
  const [q, setQ] = React.useState("")
  const [query, setQuery] = React.useState("")
  const qc = useQueryClient()
  const toast = useToast()

  React.useEffect(() => {
    const t = window.setTimeout(() => setQuery(q.trim()), 300)
    return () => window.clearTimeout(t)
  }, [q])

  const run = async (action: Action) => {
    const ids = [...selected]
    setBusy(true)
    let ok = 0
    const failed: string[] = []
    // One at a time: release goes through the mail server, and the API has
    // no bulk endpoint.
    for (const id of ids) {
      try {
        if (action === "release") {
          await unwrap(api.POST("/messages/{id}/release", { params: { path: { id } } }))
        } else {
          await unwrap(api.DELETE("/messages/{id}", { params: { path: { id } } }))
        }
        ok++
      } catch (e) {
        failed.push(`${id}: ${e instanceof Error ? e.message : String(e)}`)
      }
    }
    setBusy(false)
    setSelected(new Set())
    void qc.invalidateQueries({ queryKey: ["messages"] })
    void qc.invalidateQueries({ queryKey: ["overview"] })
    void qc.invalidateQueries({ queryKey: ["message"] })
    const verb = action === "release" ? "Released" : "Deleted"
    if (ok) toast("success", `${verb} ${ok} message${ok === 1 ? "" : "s"}.`)
    if (failed.length) toast("error", `${failed.length} failed. ${failed.slice(0, 3).join("; ")}`)
  }

  const n = selected.size
  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          value={q}
          onChange={(e) => setQ(e.target.value)}
          placeholder="Sender, recipient or subject"
          aria-label="Search held mail"
          className="h-7 w-64 text-xs"
        />
        <div className="ml-auto flex items-center gap-2">
          <span className="text-xs text-muted-foreground">{n ? `${n} selected` : "Select messages to act on"}</span>
          <Button size="sm" variant="outline" disabled={!n || busy} onClick={() => setConfirm("release")}>
            <ArchiveRestoreIcon /> Release
          </Button>
          <Button size="sm" variant="destructive" disabled={!n || busy} onClick={() => setConfirm("delete")}>
            <Trash2Icon /> Delete
          </Button>
        </div>
      </div>
      <MessagesTable
        filter={{ state: "held", ...(query ? { q: query } : {}) }}
        selectable
        selected={selected}
        onSelectedChange={setSelected}
        emptyTitle="Quarantine is empty"
        emptyText="No message is held right now."
      />
      <Confirm
        open={confirm === "release"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={`Release ${n} message${n === 1 ? "" : "s"}?`}
        confirmLabel="Release"
        onConfirm={() => void run("release")}
      >
        The messages are delivered to their recipients through the mail server. A message the server refuses stays
        held.
      </Confirm>
      <Confirm
        open={confirm === "delete"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title={`Delete ${n} message${n === 1 ? "" : "s"} for good?`}
        confirmLabel="Delete"
        destructive
        onConfirm={() => void run("delete")}
      >
        The stored originals are removed and cannot be released afterwards. The records of what the gateway found
        are kept.
      </Confirm>
    </div>
  )
}
