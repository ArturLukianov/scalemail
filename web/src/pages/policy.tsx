import { usePolicy } from "@/api/hooks"
import { DispositionBadge } from "@/components/badges"
import { EmptyState, ErrorState, LoadingBlock } from "@/components/states"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { fmtMs } from "@/lib/format"
import { cn } from "@/lib/utils"

export function PolicyPage() {
  const q = usePolicy()
  if (q.isPending)
    return (
      <div className="flex flex-col gap-4">
        <LoadingBlock className="h-28" />
        <LoadingBlock className="h-64" />
      </div>
    )
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const p = q.data
  const t = p.thresholds
  return (
    <div className="flex flex-col gap-4">
      <p className="text-xs text-muted-foreground">
        Read-only view of the configuration in force. Change it in the gateway configuration file and restart.
      </p>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card size="sm">
          <CardHeader>
            <CardTitle className="text-sm">Thresholds</CardTitle>
            <CardDescription className="text-xs">the disposition for a total score</CardDescription>
          </CardHeader>
          <CardContent>
            <dl className="grid grid-cols-[auto_1fr] items-center gap-x-4 gap-y-1.5 text-xs">
              <dt>
                <DispositionBadge value="accept" />
              </dt>
              <dd className="font-mono">score &lt; {t.tag ?? "?"}</dd>
              <dt>
                <DispositionBadge value="tag" />
              </dt>
              <dd className="font-mono">score ≥ {t.tag ?? "?"}</dd>
              <dt>
                <DispositionBadge value="quarantine" />
              </dt>
              <dd className="font-mono">score ≥ {t.quarantine ?? "?"}</dd>
              <dt>
                <DispositionBadge value="reject" />
              </dt>
              <dd className="font-mono">score ≥ {t.reject ?? "?"}</dd>
            </dl>
          </CardContent>
        </Card>
        <Card size="sm">
          <CardHeader>
            <CardTitle className="text-sm">Local domains</CardTitle>
            <CardDescription className="text-xs">mail to these is inbound</CardDescription>
          </CardHeader>
          <CardContent>
            {p.local_domains?.length ? (
              <ul className="flex flex-wrap gap-1.5">
                {p.local_domains.map((d) => (
                  <li key={d} className="rounded border px-1.5 py-0.5 font-mono text-xs">
                    {d}
                  </li>
                ))}
              </ul>
            ) : (
              <span className="text-xs text-muted-foreground">none</span>
            )}
          </CardContent>
        </Card>
      </div>
      <Card size="sm">
        <CardHeader>
          <CardTitle className="text-sm">Plugins</CardTitle>
          <CardDescription className="text-xs">in configuration order; phases run extract → expensive</CardDescription>
        </CardHeader>
        <CardContent>
          {!p.plugins.length ? (
            <EmptyState title="No plugins configured" />
          ) : (
            <Table className="text-xs">
              <TableHeader>
                <TableRow>
                  <TableHead className="w-8 text-right">#</TableHead>
                  <TableHead>Name</TableHead>
                  <TableHead>Type</TableHead>
                  <TableHead>Phase</TableHead>
                  <TableHead>Enabled</TableHead>
                  <TableHead className="text-right">Timeout</TableHead>
                  <TableHead>On error</TableHead>
                  <TableHead>When</TableHead>
                  <TableHead>Blocking</TableHead>
                  <TableHead className="text-right">Max score</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {p.plugins.map((pl, i) => (
                  <TableRow key={`${pl.name}-${i}`} className={cn(pl.enabled === false && "text-muted-foreground")}>
                    <TableCell className="text-right font-mono text-muted-foreground">{i + 1}</TableCell>
                    <TableCell className="font-mono font-medium">{pl.name}</TableCell>
                    <TableCell className="font-mono">{pl.type}</TableCell>
                    <TableCell>{pl.phase}</TableCell>
                    <TableCell>{pl.enabled === false ? "no" : "yes"}</TableCell>
                    <TableCell className="text-right font-mono">{fmtMs(pl.timeout_ms)}</TableCell>
                    <TableCell className="font-mono">{pl.on_error || "—"}</TableCell>
                    <TableCell className="max-w-xs font-mono whitespace-normal break-words">
                      {pl.when || <span className="text-muted-foreground">always</span>}
                    </TableCell>
                    <TableCell>{pl.allow_blocking ? <span className="text-disp-reject">yes</span> : "no"}</TableCell>
                    <TableCell className="text-right font-mono">{pl.max_score || "—"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </div>
  )
}
