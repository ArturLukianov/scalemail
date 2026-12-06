import { usePluginStats, usePolicy } from "@/api/hooks"
import { EmptyState, ErrorState, LoadingRows } from "@/components/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { WindowPicker } from "@/components/window-picker"
import { useWindow } from "@/hooks/use-window"
import { fmtInt, fmtMs, fmtUsd } from "@/lib/format"
import { cn } from "@/lib/utils"

function Health({ type, enabled, healthy }: { type: string; enabled: boolean; healthy?: boolean }) {
  if (!enabled) return <span className="text-muted-foreground">disabled</span>
  if (type !== "grpc") return <span className="text-muted-foreground">in process</span>
  if (healthy === undefined) return <span className="text-muted-foreground">unknown</span>
  return (
    <span className={cn("inline-flex items-center gap-1.5", healthy ? "text-disp-accept" : "text-disp-reject")}>
      <span className={cn("size-2 rounded-full", healthy ? "bg-disp-accept" : "bg-disp-reject")} />
      {healthy ? "healthy" : "failing"}
    </span>
  )
}

export function PluginsPage() {
  const [win, setWin] = useWindow()
  const q = usePluginStats(win)
  const policy = usePolicy()
  const order = new Map((policy.data?.plugins ?? []).map((p, i) => [p.name ?? "", i]))
  const rows = [...(q.data?.items ?? [])].sort(
    (a, b) => (order.get(a.plugin) ?? 1e9) - (order.get(b.plugin) ?? 1e9)
  )

  return (
    <div className="flex flex-col gap-3">
      <div className="flex items-center gap-2">
        <span className="text-xs text-muted-foreground">Pipeline order; counts over the last {win}.</span>
        <div className="ml-auto">
          <WindowPicker value={win} onChange={setWin} />
        </div>
      </div>
      {q.isPending ? (
        <LoadingRows rows={8} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !rows.length ? (
        <EmptyState title="No plugins configured">The gateway runs with an empty pipeline.</EmptyState>
      ) : (
        <div className="overflow-hidden rounded-lg border">
          <Table className="text-xs">
            <TableHeader className="bg-muted/40">
              <TableRow>
                <TableHead className="w-8 text-right">#</TableHead>
                <TableHead>Plugin</TableHead>
                <TableHead>Phase</TableHead>
                <TableHead>Type</TableHead>
                <TableHead>Health</TableHead>
                <TableHead className="text-right">Runs</TableHead>
                <TableHead className="text-right">Skipped</TableHead>
                <TableHead className="text-right">Errors</TableHead>
                <TableHead className="text-right">Findings</TableHead>
                <TableHead className="text-right">Score</TableHead>
                <TableHead className="text-right">p50</TableHead>
                <TableHead className="text-right">p95</TableHead>
                <TableHead className="text-right">Tokens in/out</TableHead>
                <TableHead className="text-right">Cost</TableHead>
              </TableRow>
            </TableHeader>
            <TableBody>
              {rows.map((p) => {
                const m = p.metrics_sum ?? {}
                const errRate = p.runs ? p.errors / p.runs : 0
                return (
                  <TableRow key={p.plugin} className={cn(!p.enabled && "text-muted-foreground")}>
                    <TableCell className="text-right font-mono text-muted-foreground">
                      {order.has(p.plugin) ? (order.get(p.plugin) ?? 0) + 1 : "—"}
                    </TableCell>
                    <TableCell>
                      <span className="font-mono font-medium">{p.plugin}</span>
                      {p.version && <span className="ml-1.5 font-mono text-muted-foreground">v{p.version}</span>}
                    </TableCell>
                    <TableCell>{p.phase}</TableCell>
                    <TableCell className="font-mono">{p.type}</TableCell>
                    <TableCell>
                      <Health type={p.type} enabled={p.enabled} healthy={p.healthy} />
                    </TableCell>
                    <TableCell className="text-right font-mono tabular-nums">{fmtInt(p.runs)}</TableCell>
                    <TableCell className="text-right font-mono tabular-nums">{fmtInt(p.skipped)}</TableCell>
                    <TableCell
                      className={cn("text-right font-mono tabular-nums", p.errors > 0 && "text-disp-reject")}
                      title={p.runs ? `${(errRate * 100).toFixed(1)}% of runs` : undefined}
                    >
                      {fmtInt(p.errors)}
                    </TableCell>
                    <TableCell className="text-right font-mono tabular-nums">{fmtInt(p.findings)}</TableCell>
                    <TableCell className="text-right font-mono tabular-nums">{fmtInt(p.score_total)}</TableCell>
                    <TableCell className="text-right font-mono tabular-nums">{fmtMs(p.duration_ms_p50)}</TableCell>
                    <TableCell className="text-right font-mono tabular-nums">{fmtMs(p.duration_ms_p95)}</TableCell>
                    <TableCell className="text-right font-mono tabular-nums">
                      {m.tokens_in !== undefined || m.tokens_out !== undefined
                        ? `${fmtInt(m.tokens_in ?? 0)} / ${fmtInt(m.tokens_out ?? 0)}`
                        : "—"}
                    </TableCell>
                    <TableCell className="text-right font-mono tabular-nums">
                      {m.cost_usd !== undefined ? fmtUsd(m.cost_usd) : "—"}
                    </TableCell>
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </div>
      )}
    </div>
  )
}
