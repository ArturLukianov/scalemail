import * as React from "react"
import { useNavigate } from "react-router"

import { useRules } from "@/api/hooks"
import { SeverityBadge } from "@/components/badges"
import { EmptyState, ErrorState, LoadingRows } from "@/components/states"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { WindowPicker } from "@/components/window-picker"
import { useWindow } from "@/hooks/use-window"
import { useHotkeys } from "@/hooks/use-hotkeys"
import { fmtDateTime, fmtInt, fmtRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

export function RulesPage() {
  const [win, setWin] = useWindow()
  const q = useRules(win)
  const navigate = useNavigate()
  const [text, setText] = React.useState("")
  const [firedOnly, setFiredOnly] = React.useState(false)
  const [cursor, setCursor] = React.useState(-1)

  const rows = React.useMemo(() => {
    const t = text.trim().toLowerCase()
    return (q.data?.items ?? [])
      .filter((r) => !firedOnly || r.count > 0)
      .filter(
        (r) =>
          !t ||
          r.id.toLowerCase().includes(t) ||
          r.plugin.toLowerCase().includes(t) ||
          (r.description ?? "").toLowerCase().includes(t)
      )
      .sort((a, b) => b.count - a.count || a.id.localeCompare(b.id))
  }, [q.data, text, firedOnly])

  const open = (id: string) => navigate(`/messages?rule=${encodeURIComponent(id)}`)
  useHotkeys({
    j: () => setCursor((c) => Math.min(rows.length - 1, c + 1)),
    k: () => setCursor((c) => Math.max(0, c - 1)),
    Enter: () => rows[cursor] && open(rows[cursor].id),
  })

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <Input
          value={text}
          onChange={(e) => {
            setText(e.target.value)
            setCursor(-1)
          }}
          placeholder="Filter by ID, plugin or description"
          aria-label="Filter rules"
          className="h-7 w-72 text-xs"
        />
        <label className="flex items-center gap-1.5 text-xs text-muted-foreground">
          <input type="checkbox" checked={firedOnly} onChange={(e) => setFiredOnly(e.target.checked)} />
          fired in window only
        </label>
        <div className="ml-auto">
          <WindowPicker value={win} onChange={setWin} />
        </div>
      </div>
      {q.isPending ? (
        <LoadingRows rows={12} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !rows.length ? (
        <EmptyState title="No rules">
          {q.data.items.length ? "No rule matches the filter." : "The loaded plugins declare no rules."}
        </EmptyState>
      ) : (
        <div className="overflow-hidden rounded-lg border">
          <Table className="text-xs">
            <TableHeader className="bg-muted/40">
              <TableRow>
                <TableHead className="w-64">Rule</TableHead>
                <TableHead className="w-28">Plugin</TableHead>
                <TableHead className="w-24">Severity</TableHead>
                <TableHead>Description</TableHead>
                <TableHead className="w-20 text-right">Fired</TableHead>
                <TableHead className="w-32">Last seen</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((r, i) => (
                <TableRow
                  key={`${r.plugin}/${r.id}`}
                  className={cn(
                    "cursor-pointer",
                    r.count === 0 && "text-muted-foreground",
                    cursor === i && "outline-2 -outline-offset-2 outline-ring"
                  )}
                  data-state={cursor === i ? "selected" : undefined}
                  onClick={() => open(r.id)}
                  title="Show the messages where this rule fired"
                >
                  <TableCell className="font-mono font-medium">{r.id}</TableCell>
                  <TableCell className="font-mono">{r.plugin}</TableCell>
                  <TableCell>
                    <SeverityBadge value={r.default_severity} />
                  </TableCell>
                  <TableCell className="whitespace-normal">{r.description || "—"}</TableCell>
                  <TableCell className="text-right font-mono tabular-nums">{fmtInt(r.count)}</TableCell>
                  <TableCell title={fmtDateTime(r.last_seen)}>{r.last_seen ? fmtRelative(r.last_seen) : "—"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  )
}
