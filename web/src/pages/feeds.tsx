import { RssIcon } from "lucide-react"

import { useFeeds } from "@/api/hooks"
import { EmptyState, ErrorState, LoadingRows } from "@/components/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { fmtDateTime, fmtInt, fmtRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

export function FeedsPage() {
  const q = useFeeds()
  if (q.isPending) return <LoadingRows rows={4} />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  if (!q.data.items.length) {
    return (
      <EmptyState title="No indicator feeds" icon={RssIcon}>
        No loaded plugin keeps indicator feeds. Enable the ioc plugin with at least one feed.
      </EmptyState>
    )
  }
  return (
    <div className="overflow-hidden rounded-lg border">
      <Table className="text-xs">
        <TableHeader className="bg-muted/40">
          <TableRow>
            <TableHead className="w-40">Feed</TableHead>
            <TableHead>Source</TableHead>
            <TableHead className="w-24 text-right">Indicators</TableHead>
            <TableHead className="w-36">Last refresh</TableHead>
            <TableHead>Last error</TableHead>
            <TableHead className="w-20 text-right">Matches</TableHead>
          </TableRow>
        </TableHeader>
        <TableBody>
          {q.data.items.map((f) => (
            <TableRow key={f.name}>
              <TableCell className="font-mono font-medium">{f.name}</TableCell>
              {/* Configured by the operator, not taken from mail; still text, not a link. */}
              <TableCell className="max-w-md truncate font-mono text-muted-foreground" title={f.url}>
                {f.url || "—"}
              </TableCell>
              <TableCell className="text-right font-mono tabular-nums">{fmtInt(f.indicators)}</TableCell>
              <TableCell title={fmtDateTime(f.last_success)}>
                {f.last_success ? fmtRelative(f.last_success) : <span className="text-disp-reject">never</span>}
              </TableCell>
              <TableCell className={cn("whitespace-normal break-words", f.last_error && "text-disp-reject")}>
                {f.last_error || <span className="text-muted-foreground">—</span>}
              </TableCell>
              <TableCell className="text-right font-mono tabular-nums">{fmtInt(f.matches ?? 0)}</TableCell>
            </TableRow>
          ))}
        </TableBody>
      </Table>
    </div>
  )
}
