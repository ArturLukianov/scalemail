import * as React from "react"
import { Link, useNavigate } from "react-router"

import type { MessageQuery, MessageSummary } from "@/api/client"
import { useMessages } from "@/api/hooks"
import { DirectionBadge, DispositionBadge, SeverityBadge, StateBadge } from "@/components/badges"
import { EmptyState, ErrorState, LoadingRows } from "@/components/states"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { useHotkeys } from "@/hooks/use-hotkeys"
import { fmtDateTime, fmtRelative, parseAddress } from "@/lib/format"
import { cn } from "@/lib/utils"

interface Props {
  filter: Omit<MessageQuery, "cursor" | "limit">
  selectable?: boolean
  selected?: Set<string>
  onSelectedChange?: (s: Set<string>) => void
  emptyTitle?: string
  emptyText?: React.ReactNode
}

/** What the recipient sees as the sender, falling back to the envelope. */
function SenderCell({ m }: { m: MessageSummary }) {
  const shown = parseAddress(m.header_from)
  const name = shown.name || shown.address || m.mail_from || "<>"
  return (
    <div className="flex min-w-0 flex-col">
      <span className="truncate">{name}</span>
      <span className="truncate font-mono text-[11px] text-muted-foreground">{m.mail_from || "<>"}</span>
    </div>
  )
}

export function MessagesTable({
  filter,
  selectable,
  selected,
  onSelectedChange,
  emptyTitle = "No messages",
  emptyText = "Nothing matches these filters.",
}: Props) {
  const q = useMessages(filter)
  const navigate = useNavigate()
  const rows = React.useMemo(() => q.data?.pages.flatMap((p) => p.items) ?? [], [q.data])
  const rowRefs = React.useRef<(HTMLTableRowElement | null)[]>([])
  // The keyboard cursor belongs to one filter: a new filter starts unselected.
  const filterKey = JSON.stringify(filter)
  const [sel, setSel] = React.useState({ key: filterKey, i: -1 })
  const cursor = sel.key === filterKey ? sel.i : -1
  const setCursor = (i: number) => setSel({ key: filterKey, i })

  const move = (d: number) => {
    if (!rows.length) return
    const next = Math.max(0, Math.min(rows.length - 1, cursor + d))
    setCursor(next)
    rowRefs.current[next]?.scrollIntoView({ block: "nearest" })
  }
  const open = (m: MessageSummary) => navigate(`/messages/${encodeURIComponent(m.id)}`)

  useHotkeys({
    j: () => move(1),
    k: () => move(-1),
    Enter: () => {
      if (cursor >= 0 && rows[cursor]) open(rows[cursor])
    },
  })

  if (q.isPending) return <LoadingRows rows={12} />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  if (!rows.length) return <EmptyState title={emptyTitle}>{emptyText}</EmptyState>

  const toggle = (id: string, on: boolean) => {
    if (!selected || !onSelectedChange) return
    const s = new Set(selected)
    if (on) s.add(id)
    else s.delete(id)
    onSelectedChange(s)
  }
  const allOn = selectable && selected ? rows.length > 0 && rows.every((r) => selected.has(r.id)) : false

  return (
    <div className="flex flex-col gap-3">
      <div className="overflow-hidden rounded-lg border">
        <Table className="text-xs">
          <TableHeader className="bg-muted/40">
            <TableRow>
              {selectable && (
                <TableHead className="w-8">
                  <Checkbox
                    aria-label="Select all loaded"
                    checked={allOn}
                    onCheckedChange={(on) =>
                      onSelectedChange?.(on ? new Set(rows.map((r) => r.id)) : new Set())
                    }
                  />
                </TableHead>
              )}
              <TableHead className="w-36">Received</TableHead>
              <TableHead className="w-10">Dir</TableHead>
              <TableHead className="w-56">From</TableHead>
              <TableHead className="w-44">To</TableHead>
              <TableHead>Subject</TableHead>
              <TableHead className="w-14 text-right">Score</TableHead>
              <TableHead className="w-24">Verdict</TableHead>
              <TableHead className="w-20">Top</TableHead>
              <TableHead className="w-12 text-right">Hits</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {rows.map((m, i) => (
              <TableRow
                key={m.id}
                ref={(el) => {
                  rowRefs.current[i] = el
                }}
                data-state={cursor === i ? "selected" : undefined}
                aria-selected={cursor === i}
                className={cn("cursor-pointer", cursor === i && "outline-2 -outline-offset-2 outline-ring")}
                onClick={() => open(m)}
              >
                {selectable && (
                  <TableCell onClick={(e) => e.stopPropagation()}>
                    <Checkbox
                      aria-label="Select message"
                      checked={selected?.has(m.id) ?? false}
                      onCheckedChange={(on) => toggle(m.id, on)}
                    />
                  </TableCell>
                )}
                <TableCell className="font-mono whitespace-nowrap" title={fmtRelative(m.received_at)}>
                  {fmtDateTime(m.received_at)}
                </TableCell>
                <TableCell>
                  <DirectionBadge value={m.direction} />
                </TableCell>
                <TableCell className="max-w-56">
                  <SenderCell m={m} />
                </TableCell>
                <TableCell className="max-w-44 truncate font-mono text-[11px]">
                  {m.rcpt_to.join(", ")}
                </TableCell>
                <TableCell className="max-w-0 truncate">
                  <Link
                    to={`/messages/${encodeURIComponent(m.id)}`}
                    className="hover:underline"
                    onClick={(e) => e.stopPropagation()}
                  >
                    {m.subject || <span className="text-muted-foreground italic">(no subject)</span>}
                  </Link>
                </TableCell>
                <TableCell className="text-right font-mono tabular-nums">{m.score}</TableCell>
                <TableCell>
                  <div className="flex items-center gap-1">
                    <DispositionBadge value={m.disposition} />
                    <StateBadge value={m.state} />
                  </div>
                </TableCell>
                <TableCell>
                  <SeverityBadge value={m.top_severity} />
                </TableCell>
                <TableCell className="text-right font-mono tabular-nums">{m.findings_count}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>
      <div className="flex items-center justify-between text-xs text-muted-foreground">
        <span>
          {rows.length} loaded{q.hasNextPage ? ", more available" : ", end of list"}
          {q.isFetching && !q.isFetchingNextPage ? " · refreshing" : ""}
        </span>
        {q.hasNextPage && (
          <Button
            variant="outline"
            size="sm"
            disabled={q.isFetchingNextPage}
            onClick={() => void q.fetchNextPage()}
          >
            {q.isFetchingNextPage ? "Loading…" : "Load next page"}
          </Button>
        )}
      </div>
    </div>
  )
}
