import * as React from "react"
import { Link } from "react-router"
import { ChevronLeftIcon, ChevronRightIcon, ScrollTextIcon } from "lucide-react"

import { useAudit } from "@/api/auth"
import { AUDIT_ACTIONS, type AuditAction, type AuditEntry, type AuditQuery } from "@/api/client"
import { Chip } from "@/components/badges"
import { FacetMenu, FilterBar, RefreshButton, ResetFilters, SearchInput } from "@/components/filters"
import { Page, PageHeader } from "@/components/page"
import { EmptyState, ErrorState, LoadingRows } from "@/components/states"
import { Button } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { useParam } from "@/hooks/use-param"
import { ACTION_LABEL } from "@/lib/auth"
import { fmtDateTime, fmtRelative } from "@/lib/format"
import type { Tone } from "@/lib/tones"

const RESULT_TONE: Record<AuditEntry["result"], Tone> = { success: "green", failure: "red", throttled: "amber" }

function Target({ e }: { e: AuditEntry }) {
  if (!e.target) return <span className="text-muted-foreground">-</span>
  if (e.action === "message.release" || e.action === "message.delete")
    return (
      <Link to={`/messages/${encodeURIComponent(e.target)}`} className="font-mono text-xs underline-offset-4 hover:underline">
        {e.target}
      </Link>
    )
  if (e.action.startsWith("blocklist.") && !e.target.startsWith("#"))
    return (
      <Link to={`/policy/blocklist?q=${encodeURIComponent(e.target)}`} className="font-mono text-xs underline-offset-4 hover:underline">
        {e.target}
      </Link>
    )
  return <span className="font-mono text-xs">{e.target}</span>
}

export function AuditPage() {
  const [params, set] = useParam()
  const user = params.get("user") ?? ""
  const actionParam = params.get("action")
  const action = actionParam && (AUDIT_ACTIONS as string[]).includes(actionParam) ? (actionParam as AuditAction) : undefined
  const filter: Omit<AuditQuery, "cursor" | "limit"> = {}
  if (user) filter.user = user
  if (action) filter.action = action
  const active = (user ? 1 : 0) + (action ? 1 : 0)
  const commitUser = React.useCallback((v: string) => set({ user: v.trim().toLowerCase() || undefined }), [set])

  const q = useAudit(filter)
  const pages = q.data?.pages ?? []
  const filterKey = JSON.stringify(filter)
  const [pageState, setPageState] = React.useState({ key: filterKey, i: 0 })
  const pageIndex = pageState.key === filterKey ? Math.min(pageState.i, Math.max(0, pages.length - 1)) : 0
  const setPage = (i: number) => setPageState({ key: filterKey, i })
  const rows = pages[pageIndex]?.items ?? []
  const hasNext = pageIndex + 1 < pages.length || q.hasNextPage
  const first = pages.slice(0, pageIndex).reduce((n, p) => n + p.items.length, 0)
  const next = async () => {
    if (pageIndex + 1 < pages.length) setPage(pageIndex + 1)
    else if (q.hasNextPage) {
      await q.fetchNextPage()
      setPage(pageIndex + 1)
    }
  }

  return (
    <Page>
      <PageHeader crumbs={[{ label: "Overview", to: "/" }, { label: "Audit log" }]} title="Audit log" />
      <FilterBar
        search={<SearchInput value={user} onCommit={commitUser} placeholder="User name" label="Filter by user" />}
        end={<RefreshButton keys={[["audit"]]} />}
      >
        <FacetMenu
          label="Action"
          value={action}
          onChange={(v) => set({ action: v })}
          options={AUDIT_ACTIONS.map((a) => ({ value: a, label: ACTION_LABEL[a] }))}
        />
        <ResetFilters count={active} onReset={() => set({ user: undefined, action: undefined })} />
      </FilterBar>
      {q.isPending ? (
        <LoadingRows rows={10} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !rows.length ? (
        <EmptyState title={active ? "No entry matches" : "No entries yet"} icon={ScrollTextIcon} />
      ) : (
        <div className="flex flex-col gap-4">
          <Table>
            <TableHeader>
              <tr>
                <TableHead className="w-44">Time</TableHead>
                <TableHead className="w-40">User</TableHead>
                <TableHead className="w-44">Action</TableHead>
                <TableHead>Target</TableHead>
                <TableHead className="w-28">Result</TableHead>
                <TableHead className="w-40">Client address</TableHead>
                <TableHead>Detail</TableHead>
              </tr>
            </TableHeader>
            <TableBody>
              {rows.map((e) => (
                <TableRow key={e.id}>
                  <TableCell className="font-mono text-xs whitespace-nowrap text-label" title={fmtRelative(e.time)}>
                    {fmtDateTime(e.time)}
                  </TableCell>
                  <TableCell className="max-w-40 truncate font-mono text-xs">
                    {e.user || <span className="text-muted-foreground">-</span>}
                  </TableCell>
                  <TableCell>{ACTION_LABEL[e.action] ?? e.action}</TableCell>
                  <TableCell className="max-w-0 truncate">
                    <Target e={e} />
                  </TableCell>
                  <TableCell>
                    <Chip tone={RESULT_TONE[e.result] ?? "gray"}>{e.result}</Chip>
                  </TableCell>
                  <TableCell className="font-mono text-xs text-label">{e.client_ip || "-"}</TableCell>
                  <TableCell className="max-w-0 truncate text-muted-foreground" title={e.detail}>
                    {e.detail || "-"}
                  </TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
          <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-muted-foreground">
            <span>
              Showing {first + 1}-{first + rows.length}
              {hasNext ? "" : ` of ${first + rows.length}`}
            </span>
            <div className="flex items-center gap-2">
              <Button variant="outline" size="sm" disabled={pageIndex === 0} onClick={() => setPage(pageIndex - 1)}>
                <ChevronLeftIcon /> Previous
              </Button>
              <span className="flex h-9 min-w-9 items-center justify-center rounded-md border bg-secondary px-2 font-medium text-foreground tabular-nums">
                {pageIndex + 1}
              </span>
              <Button variant="outline" size="sm" disabled={!hasNext || q.isFetchingNextPage} onClick={() => void next()}>
                {q.isFetchingNextPage ? "Loading…" : "Next"} <ChevronRightIcon />
              </Button>
            </div>
          </div>
        </div>
      )}
    </Page>
  )
}
