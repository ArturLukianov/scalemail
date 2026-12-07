import * as React from "react"
import { Link } from "react-router"
import { ChevronLeftIcon, ChevronRightIcon, ScrollTextIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { useAudit } from "@/api/auth"
import { AUDIT_ACTIONS, type AuditAction, type AuditEntry, type AuditQuery } from "@/api/client"
import { Chip } from "@/components/badges"
import { FacetMenu, FilterBar, RefreshButton, ResetFilters, SearchInput } from "@/components/filters"
import { Page, PageHeader } from "@/components/page"
import { EmptyState, ErrorState, LoadingRows } from "@/components/states"
import { Button } from "@/components/ui/button"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { useParam } from "@/hooks/use-param"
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
  const { t } = useTranslation()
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
      <PageHeader crumbs={[{ label: t("nav.overview"), to: "/" }, { label: t("nav.audit") }]} title={t("audit.title")} />
      <FilterBar
        search={
          <SearchInput value={user} onCommit={commitUser} placeholder={t("audit.userPlaceholder")} label={t("audit.userLabel")} />
        }
        end={<RefreshButton keys={[["audit"]]} />}
      >
        <FacetMenu
          label={t("audit.action")}
          value={action}
          onChange={(v) => set({ action: v })}
          options={AUDIT_ACTIONS.map((a) => ({ value: a, label: t(`audit.actions.${a}`) }))}
        />
        <ResetFilters count={active} onReset={() => set({ user: undefined, action: undefined })} />
      </FilterBar>
      {q.isPending ? (
        <LoadingRows rows={10} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !rows.length ? (
        <EmptyState title={active ? t("audit.noMatch") : t("audit.empty")} icon={ScrollTextIcon} />
      ) : (
        <div className="flex flex-col gap-4">
          <Table>
            <TableHeader>
              <tr>
                <TableHead className="w-44">{t("audit.col.time")}</TableHead>
                <TableHead className="w-40">{t("audit.col.user")}</TableHead>
                <TableHead className="w-44">{t("audit.col.action")}</TableHead>
                <TableHead>{t("audit.col.target")}</TableHead>
                <TableHead className="w-28">{t("audit.col.result")}</TableHead>
                <TableHead className="w-40">{t("audit.col.client")}</TableHead>
                <TableHead>{t("audit.col.detail")}</TableHead>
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
                  <TableCell>{t(`audit.actions.${e.action}`, { defaultValue: e.action })}</TableCell>
                  <TableCell className="max-w-0 truncate">
                    <Target e={e} />
                  </TableCell>
                  <TableCell>
                    <Chip tone={RESULT_TONE[e.result] ?? "gray"}>{t(`audit.result.${e.result}`, { defaultValue: e.result })}</Chip>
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
              {hasNext
                ? t("common.showing", { from: first + 1, to: first + rows.length })
                : t("common.showingOf", { from: first + 1, to: first + rows.length, total: first + rows.length })}
            </span>
            <div className="flex items-center gap-2">
              <Button variant="outline" size="sm" disabled={pageIndex === 0} onClick={() => setPage(pageIndex - 1)}>
                <ChevronLeftIcon /> {t("common.previous")}
              </Button>
              <span className="flex h-9 min-w-9 items-center justify-center rounded-md border bg-secondary px-2 font-medium text-foreground tabular-nums">
                {pageIndex + 1}
              </span>
              <Button variant="outline" size="sm" disabled={!hasNext || q.isFetchingNextPage} onClick={() => void next()}>
                {q.isFetchingNextPage ? t("common.loadingMore") : t("common.next")} <ChevronRightIcon />

              </Button>
            </div>
          </div>
        </div>
      )}
    </Page>
  )
}
