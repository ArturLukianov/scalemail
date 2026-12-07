import * as React from "react"
import { ChevronLeftIcon, ChevronRightIcon, InboxIcon, ListFilterIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import type { MessageQuery, MessageSummary } from "@/api/client"
import { useMessages } from "@/api/hooks"
import { DeliveredBadge, DirectionBadge, DispositionBadge, SeverityBadge, StateBadge, TrapBadge } from "@/components/badges"
import { EmptyState, ErrorState, LoadingRows } from "@/components/states"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { useHotkeys } from "@/hooks/use-hotkeys"
import { fmtDateTime, fmtRelative, fmtShortTime, parseAddress } from "@/lib/format"
import { cn } from "@/lib/utils"

type Filter = Omit<MessageQuery, "cursor" | "limit">

interface Props {
  filter: Filter
  /** The message open in the side panel, if any. */
  openId?: string
  onOpen: (id: string) => void
  /** Narrow layout while the side panel takes part of the width. */
  compact?: boolean
  selectable?: boolean
  selected?: Set<string>
  onSelectedChange?: (s: Set<string>) => void
  emptyTitle?: string
  emptyText?: React.ReactNode
  emptyAction?: React.ReactNode
  /** Filters that are set, to mark their column headers. */
  filtered?: Partial<Record<"disposition" | "direction" | "score" | "state", boolean>>
  /** Leave out the verdict badge when every row on the page has the same one (the Quarantine page). */
  omitUniformVerdict?: boolean
}

/** What the recipient sees as the sender, with the envelope sender under it. */
function SenderCell({ m }: { m: MessageSummary }) {
  const shown = parseAddress(m.header_from)
  const name = shown.name || shown.address || m.mail_from || "<>"
  return (
    <div className="flex min-w-0 flex-col">
      <span className="truncate font-medium">{name}</span>
      <span className="truncate font-mono text-[11px] text-muted-foreground">{m.mail_from || "<>"}</span>
    </div>
  )
}

/** Narrow layout beside an open panel: sender and time over the subject. */
function CompactCell({ m }: { m: MessageSummary }) {
  const { t } = useTranslation()
  const shown = parseAddress(m.header_from)
  const name = shown.name || shown.address || m.mail_from || "<>"
  return (
    <div className="flex min-w-0 flex-col gap-0.5">
      <div className="flex min-w-0 items-baseline gap-2">
        <span className="truncate font-medium">{name}</span>
        <span className="ml-auto shrink-0 font-mono text-[11px] text-muted-foreground" title={fmtDateTime(m.received_at)}>
          {fmtRelative(m.received_at)}
        </span>
      </div>
      <span className="truncate text-label">
        {m.subject || <span className="text-muted-foreground italic">{t("common.noSubject")}</span>}
      </span>
    </div>
  )
}

function HeadLabel({ children, on }: { children: React.ReactNode; on?: boolean }) {
  const { t } = useTranslation()
  return (
    <span className={cn("inline-flex items-center gap-1 whitespace-nowrap", on && "text-active")}>
      {children}
      {on && <ListFilterIcon className="size-3" aria-label={t("common.filtered")} />}
    </span>
  )
}

export function MessagesTable({
  filter,
  openId,
  onOpen,
  compact,
  selectable,
  selected,
  onSelectedChange,
  emptyTitle,
  emptyText,
  emptyAction,
  filtered = {},
  omitUniformVerdict,
}: Props) {
  const { t } = useTranslation()
  const q = useMessages(filter)
  const pages = React.useMemo(() => q.data?.pages ?? [], [q.data])
  // Paging belongs to one filter: a new filter starts on the first page.
  const filterKey = JSON.stringify(filter)
  const [pageState, setPageState] = React.useState({ key: filterKey, i: 0 })
  const pageIndex = pageState.key === filterKey ? Math.min(pageState.i, Math.max(0, pages.length - 1)) : 0
  const setPage = (i: number) => setPageState({ key: filterKey, i })
  const rows = React.useMemo(() => pages[pageIndex]?.items ?? [], [pages, pageIndex])
  const rowRefs = React.useRef<(HTMLTableRowElement | null)[]>([])

  const [local, setLocal] = React.useState({ key: filterKey, i: -1 })
  const openIdx = openId ? rows.findIndex((r) => r.id === openId) : -1
  const cursor = openId ? openIdx : local.key === filterKey ? local.i : -1

  const scrollTo = (i: number) => rowRefs.current[i]?.scrollIntoView({ block: "nearest" })

  React.useEffect(() => {
    if (openIdx >= 0) rowRefs.current[openIdx]?.scrollIntoView({ block: "nearest" })
  }, [openIdx])

  const move = (d: number) => {
    if (!rows.length) return
    const next = Math.max(0, Math.min(rows.length - 1, cursor + d))
    // With the panel open, the panel follows the keyboard.
    if (openId) onOpen(rows[next].id)
    else setLocal({ key: filterKey, i: next })
    scrollTo(next)
  }

  useHotkeys({
    j: () => move(1),
    k: () => move(-1),
    Enter: () => {
      if (cursor >= 0 && rows[cursor]) onOpen(rows[cursor].id)
    },
  })

  if (q.isPending) return <LoadingRows rows={12} />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  if (!rows.length)
    return (
      <EmptyState title={emptyTitle ?? t("messages.empty")} icon={InboxIcon} action={emptyAction}>
        {emptyText ?? t("common.nothingMatches")}
      </EmptyState>
    )

  const toggle = (id: string, on: boolean) => {
    if (!selected || !onSelectedChange) return
    const s = new Set(selected)
    if (on) s.add(id)
    else s.delete(id)
    onSelectedChange(s)
  }
  const allOn = selectable && selected ? rows.every((r) => selected.has(r.id)) : false
  const someOn = selectable && selected ? rows.some((r) => selected.has(r.id)) : false
  const hideVerdict = !!omitUniformVerdict && rows.every((r) => r.disposition === rows[0].disposition)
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
    <div className="flex flex-col gap-4">
      <Table>
        <TableHeader>
          <tr>
            {selectable && (
              <TableHead className="w-10">
                <Checkbox
                  aria-label={t("messages.selectAll")}
                  checked={allOn}
                  indeterminate={someOn && !allOn}
                  onCheckedChange={(on) => {
                    const s = new Set(selected)
                    for (const r of rows) {
                      if (on) s.add(r.id)
                      else s.delete(r.id)
                    }
                    onSelectedChange?.(s)
                  }}
                />
              </TableHead>
            )}
            {compact ? (
              <TableHead className="w-full">{t("messages.col.message")}</TableHead>
            ) : (
              <>
                <TableHead className="w-28">{t("messages.col.received")}</TableHead>
                <TableHead className="w-12">
                  <HeadLabel on={filtered.direction}>{t("messages.col.dir")}</HeadLabel>
                </TableHead>
                <TableHead className="w-52">{t("messages.col.from")}</TableHead>
                <TableHead className="w-40">{t("messages.col.to")}</TableHead>
                <TableHead className="w-full">{t("messages.col.subject")}</TableHead>
              </>
            )}
            <TableHead className="w-16 text-right">
              <HeadLabel on={filtered.score}>{t("messages.col.score")}</HeadLabel>
            </TableHead>
            {hideVerdict ? (
              <TableHead className="w-24">
                <HeadLabel on={filtered.state}>{t("messages.col.state")}</HeadLabel>
              </TableHead>
            ) : (
              <TableHead className="w-36">
                <HeadLabel on={filtered.disposition}>{t("messages.col.verdict")}</HeadLabel>
              </TableHead>
            )}
            {!compact && <TableHead className="w-24">{t("messages.col.severity")}</TableHead>}
            {!compact && <TableHead className="w-20 text-right">{t("messages.col.findings")}</TableHead>}
          </tr>
        </TableHeader>
        <TableBody>
          {rows.map((m, i) => {
            const open = m.id === openId
            return (
              <TableRow
                key={m.id}
                ref={(el) => {
                  rowRefs.current[i] = el
                }}
                data-state={cursor === i || open ? "selected" : undefined}
                aria-selected={cursor === i}
                className={cn(
                  "cursor-pointer",
                  cursor === i && "[&>td]:border-y-nav-border [&>td:first-child]:shadow-[inset_3px_0_0_var(--active)]",
                  open && "[&>td]:bg-active/[0.07]"
                )}
                onClick={() => onOpen(m.id)}
              >
                {selectable && (
                  <TableCell onClick={(e) => e.stopPropagation()}>
                    <Checkbox
                      aria-label={t("messages.select")}
                      checked={selected?.has(m.id) ?? false}
                      onCheckedChange={(on) => toggle(m.id, on)}
                    />
                  </TableCell>
                )}
                {compact ? (
                  <TableCell className="h-14 max-w-0">
                    <CompactCell m={m} />
                  </TableCell>
                ) : (
                  <>
                    <TableCell className="font-mono text-xs whitespace-nowrap text-label" title={fmtDateTime(m.received_at)}>
                      {fmtShortTime(m.received_at)}
                    </TableCell>
                    <TableCell>
                      <DirectionBadge value={m.direction} />
                    </TableCell>
                    <TableCell className="max-w-52">
                      <SenderCell m={m} />
                    </TableCell>
                    <TableCell className="max-w-40 truncate font-mono text-xs text-label">{m.rcpt_to.join(", ")}</TableCell>
                    <TableCell className="max-w-0 truncate">
                      {m.trap && <TrapBadge />} {m.subject || <span className="text-muted-foreground italic">{t("common.noSubject")}</span>}
                    </TableCell>
                  </>
                )}
                <TableCell className="text-right font-mono tabular-nums">{m.score}</TableCell>
                <TableCell>
                  <div className="flex items-center gap-1">
                    {!hideVerdict && <DispositionBadge value={m.disposition} />}
                    {m.monitored && m.disposition !== "accept" && m.disposition !== "tag" && <DeliveredBadge />}
                    <StateBadge value={m.state} />
                  </div>
                </TableCell>
                {!compact && (
                  <TableCell>
                    <SeverityBadge value={m.top_severity} />
                  </TableCell>
                )}
                {!compact && (
                  <TableCell className="text-right font-mono tabular-nums text-label">{m.findings_count}</TableCell>
                )}
              </TableRow>
            )
          })}
        </TableBody>
      </Table>
      <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-muted-foreground">
        <span>
          {hasNext
            ? t("common.showing", { from: first + 1, to: first + rows.length })
            : t("common.showingOf", { from: first + 1, to: first + rows.length, total: first + rows.length })}
          {q.isFetching && !q.isFetchingNextPage ? ` · ${t("common.refreshing")}` : ""}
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
  )
}
