import * as React from "react"
import { useQueryClient } from "@tanstack/react-query"
import { ArchiveRestoreIcon, Trash2Icon } from "lucide-react"

import { useMe } from "@/api/auth"
import { api, unwrap } from "@/api/client"
import { Confirm } from "@/components/confirm"
import { RefreshButton } from "@/components/filters"
import { MessageFilterBar } from "@/components/message-filters"
import { useMessageFilter } from "@/hooks/use-message-filter"
import { useOpenItem } from "@/hooks/use-param"
import { MessagesTable } from "@/components/messages-table"
import { MessageView } from "@/components/message-view"
import { Page, PageHeader, SidePanel } from "@/components/page"
import { useToast } from "@/components/toast"
import { Button } from "@/components/ui/button"

type Action = "release" | "delete"

export function QuarantinePage() {
  const filters = useMessageFilter("quarantine")
  const { filter, active, reset } = filters
  const { openId, open } = useOpenItem()
  const { can } = useMe()
  const [selected, setSelected] = React.useState<Set<string>>(new Set())
  // A selection belongs to one filter: changing the filter clears it.
  const filterKey = JSON.stringify(filter)
  const [selFor, setSelFor] = React.useState(filterKey)
  if (selFor !== filterKey) {
    setSelFor(filterKey)
    setSelected(new Set())
  }
  // Deleted mail has no stored original left to act on.
  const actionable = filter.state !== "deleted"
  const [confirm, setConfirm] = React.useState<Action | null>(null)
  const [busy, setBusy] = React.useState(false)
  const qc = useQueryClient()
  const toast = useToast()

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
    <Page
      aside={
        openId && (
          <SidePanel
            label="Message"
            title="Held message"
            expandTo={`/messages/${encodeURIComponent(openId)}`}
            onClose={() => open(undefined)}
          >
            <MessageView id={openId} />
          </SidePanel>
        )
      }
    >
      <PageHeader
        crumbs={[{ label: "Overview", to: "/" }, { label: "Quarantine" }]}
        title="Quarantine"
        description="Mail held for review."
      />
      <MessageFilterBar
        mode="quarantine"
        state={filters}
        end={<RefreshButton keys={[["messages"], ["overview"]]} />}
      />
      {n > 0 && (
        <div
          className="flex min-h-14 flex-wrap items-center gap-3 rounded-lg border bg-card px-4 py-2 data-[on=true]:border-active/50 data-[on=true]:bg-active/[0.06]"
          data-on
        >
          <span className="text-sm">
            <span className="font-semibold tabular-nums">{n}</span> selected
          </span>
          <div className="ml-auto flex items-center gap-2">
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
              Clear selection
            </Button>
            <Button
              size="sm"
              variant="outline"
              disabled={busy || filter.state !== "held"}
              onClick={() => setConfirm("release")}
            >
              <ArchiveRestoreIcon /> Release
            </Button>
            <Button size="sm" variant="destructive" disabled={busy} onClick={() => setConfirm("delete")}>
              <Trash2Icon /> Delete
            </Button>
          </div>
        </div>
      )}
      <MessagesTable
        filter={filter}
        openId={openId}
        onOpen={open}
        compact={!!openId}
        selectable={actionable && can("operate")}
        selected={selected}
        onSelectedChange={setSelected}
        omitUniformVerdict
        filtered={{
          direction: !!filter.direction,
          score: filter.min_score !== undefined,
          state: filter.state !== "held",
        }}
        emptyTitle={active ? "No message matches" : "Quarantine is empty"}
        emptyText={active ? "Nothing matches these filters." : "No message is held right now."}
        emptyAction={
          active ? (
            <Button variant="outline" size="sm" onClick={reset}>
              Reset filters
            </Button>
          ) : undefined
        }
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
    </Page>
  )
}

