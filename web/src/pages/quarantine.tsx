import * as React from "react"
import { useQueryClient } from "@tanstack/react-query"
import { ArchiveRestoreIcon, Trash2Icon } from "lucide-react"

import { api, unwrap } from "@/api/client"
import { Confirm } from "@/components/confirm"
import { FilterBar, RefreshButton, ResetFilters, SearchInput } from "@/components/filters"
import { useOpenItem, useParam } from "@/hooks/use-param"
import { MessagesTable } from "@/components/messages-table"
import { MessageView } from "@/components/message-view"
import { Page, PageHeader, SidePanel } from "@/components/page"
import { useToast } from "@/components/toast"
import { Button } from "@/components/ui/button"

type Action = "release" | "delete"

export function QuarantinePage() {
  const [params, set] = useParam()
  const { openId, open } = useOpenItem()
  const [selected, setSelected] = React.useState<Set<string>>(new Set())
  const [confirm, setConfirm] = React.useState<Action | null>(null)
  const [busy, setBusy] = React.useState(false)
  const qc = useQueryClient()
  const toast = useToast()
  const query = params.get("q") ?? ""
  const commitQ = React.useCallback((v: string) => set({ q: v.trim() || undefined }), [set])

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
        description="Mail held because its score reached the quarantine threshold. Release delivers it, delete removes the stored original."
      />
      <FilterBar
        search={<SearchInput value={query} onCommit={commitQ} placeholder="Search sender, recipient or subject" label="Search held mail" />}
        end={
          <>
            <RefreshButton keys={[["messages"], ["overview"]]} />
          </>
        }
      >

        <ResetFilters count={query ? 1 : 0} onReset={() => set({ q: undefined })} />
      </FilterBar>
      <div
        className="flex min-h-14 flex-wrap items-center gap-3 rounded-lg border bg-card px-4 py-2 data-[on=true]:border-active/50 data-[on=true]:bg-active/[0.06]"
        data-on={n > 0}
      >
        <span className="text-sm">
          {n ? (
            <>
              <span className="font-semibold tabular-nums">{n}</span> selected
            </>
          ) : (
            <span className="text-muted-foreground">Select messages with the checkboxes to release or delete them together.</span>
          )}
        </span>
        <div className="ml-auto flex items-center gap-2">
          {n > 0 && (
            <Button size="sm" variant="ghost" onClick={() => setSelected(new Set())}>
              Clear selection
            </Button>
          )}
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
        openId={openId}
        onOpen={open}
        compact={!!openId}
        selectable
        selected={selected}
        onSelectedChange={setSelected}
        emptyTitle={query ? "No held message matches" : "Quarantine is empty"}
        emptyText={query ? "Try another search." : "No message is held right now."}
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

