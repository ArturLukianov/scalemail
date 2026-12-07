import { ActivityIcon, BlocksIcon, CoinsIcon, TimerIcon, TriangleAlertIcon } from "lucide-react"

import { usePluginStats, usePolicy } from "@/api/hooks"
import { Chip, StatusDot } from "@/components/badges"
import { RefreshButton } from "@/components/filters"
import { Page, PageHeader, StatTile } from "@/components/page"
import { EmptyState, ErrorState, LoadingRows } from "@/components/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { WindowPicker } from "@/components/window-picker"
import { useParam } from "@/hooks/use-param"
import { useWindow } from "@/hooks/use-window"
import { fmtInt, fmtMs, fmtUsd } from "@/lib/format"
import { cn } from "@/lib/utils"

function Health({ type, enabled, healthy }: { type: string; enabled: boolean; healthy?: boolean }) {
  if (!enabled) return <StatusDot tone="gray">disabled</StatusDot>
  if (type !== "grpc") return <StatusDot tone="green">in process</StatusDot>
  if (healthy === undefined) return <StatusDot tone="gray">unknown</StatusDot>
  return healthy ? <StatusDot tone="green">healthy</StatusDot> : <StatusDot tone="red">failing</StatusDot>
}

const PHASE_ORDER = ["extract", "normalize", "cheap", "network", "expensive"]

export function PluginsPage() {
  const [win, setWin] = useWindow()
  const q = usePluginStats(win)
  const policy = usePolicy()
  const [params, set] = useParam()
  const view = params.get("view") === "settings" ? "settings" : "activity"
  const conf = new Map((policy.data?.plugins ?? []).map((p) => [p.name ?? "", p]))
  const order = new Map((policy.data?.plugins ?? []).map((p, i) => [p.name ?? "", i]))
  const rows = [...(q.data?.items ?? [])].sort(
    (a, b) =>
      (order.get(a.plugin) ?? 1e9) - (order.get(b.plugin) ?? 1e9) ||
      PHASE_ORDER.indexOf(a.phase) - PHASE_ORDER.indexOf(b.phase)
  )
  const runs = rows.reduce((s, p) => s + p.runs, 0)
  const errors = rows.reduce((s, p) => s + p.errors, 0)
  const cost = rows.reduce((s, p) => s + (p.metrics_sum?.cost_usd ?? 0), 0)
  const slowest = rows.reduce((m, p) => Math.max(m, p.duration_ms_p95 ?? 0), 0)

  return (
    <Page>
      <PageHeader
        crumbs={[{ label: "Overview", to: "/" }, { label: "Plugins" }]}
        title="Plugins"
        description="The pipeline in configuration order."
        actions={
          <>
            <fieldset className="inline-flex items-center gap-1 rounded-md bg-segment p-1">
              <legend className="sr-only">View</legend>
              {(["activity", "settings"] as const).map((v) => (
                <button
                  key={v}
                  type="button"
                  aria-pressed={v === view}
                  onClick={() => set({ view: v === "activity" ? undefined : v })}
                  className={cn(
                    "h-8 rounded px-3 text-[13px] font-semibold whitespace-nowrap text-muted-foreground capitalize transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring",
                    v === view && "bg-segment-active text-foreground shadow-sm"
                  )}
                >
                  {v}
                </button>
              ))}
            </fieldset>
            {view === "activity" && <WindowPicker value={win} onChange={setWin} />}
            <RefreshButton keys={[["plugin-stats"]]} />
          </>
        }
      />
      {q.isPending ? (
        <LoadingRows rows={8} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !rows.length ? (
        <EmptyState title="No plugins are configured" icon={BlocksIcon}>
          The gateway&apos;s configuration file has no entries under <code className="font-mono">plugins:</code>, so
          every message passes with score 0. Add the built-in plugins (mime, urls, idn, heuristics, auth, ioc) to the
          configuration and restart the gateway.
        </EmptyState>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
            <StatTile
              icon={BlocksIcon}
              label="Enabled plugins"
              value={`${rows.filter((p) => p.enabled).length} / ${rows.length}`}
            />
            <StatTile icon={ActivityIcon} label="Runs" value={fmtInt(runs)} sub="all plugins" />
            <StatTile
              icon={TriangleAlertIcon}
              label="Errors"
              value={fmtInt(errors)}
              sub={runs ? `${((errors / runs) * 100).toFixed(1)}% of runs` : "no runs"}
              tone={errors ? "text-tone-red" : undefined}
            />
            <StatTile icon={cost ? CoinsIcon : TimerIcon} label={cost ? "Cost" : "Slowest p95"} value={cost ? fmtUsd(cost) : fmtMs(slowest)} />
          </div>
          <Table>
            <TableHeader>
              <tr>
                <TableHead className="w-10 text-right">#</TableHead>
                <TableHead>Plugin</TableHead>
                <TableHead>Phase</TableHead>
                <TableHead>Health</TableHead>
                {view === "activity" ? (
                  <>
                    <TableHead className="text-right">Runs</TableHead>
                    <TableHead className="text-right">Skipped</TableHead>
                    <TableHead className="text-right">Errors</TableHead>
                    <TableHead className="text-right">Findings</TableHead>
                    <TableHead className="text-right">Score</TableHead>
                    <TableHead className="text-right">p50</TableHead>
                    <TableHead className="text-right">p95</TableHead>
                    <TableHead className="text-right">Tokens in/out</TableHead>
                    <TableHead className="text-right">Cost</TableHead>
                  </>
                ) : (
                  <>
                    <TableHead className="text-right">Timeout</TableHead>
                    <TableHead>On error</TableHead>
                    <TableHead>Runs when</TableHead>
                    <TableHead>May block</TableHead>
                    <TableHead className="text-right">Max score</TableHead>
                  </>
                )}
              </tr>
            </TableHeader>
            <TableBody>
              {rows.map((p) => {
                const m = p.metrics_sum ?? {}
                const errRate = p.runs ? p.errors / p.runs : 0
                const c = conf.get(p.plugin)
                return (
                  <TableRow key={p.plugin} className={cn(!p.enabled && "text-muted-foreground")}>
                    <TableCell className="text-right font-mono text-xs text-muted-foreground">
                      {order.has(p.plugin) ? (order.get(p.plugin) ?? 0) + 1 : "-"}
                    </TableCell>
                    <TableCell>
                      <span className="font-mono font-semibold">{p.plugin}</span>
                      {p.version && <span className="ml-1.5 font-mono text-xs text-muted-foreground">v{p.version}</span>}
                      <Chip tone="gray" className="ml-2 h-5 px-1.5 font-mono text-[11px]">
                        {p.type}
                      </Chip>
                    </TableCell>
                    <TableCell>{p.phase}</TableCell>
                    <TableCell>
                      <Health type={p.type} enabled={p.enabled} healthy={p.healthy} />
                    </TableCell>
                    {view === "activity" ? (
                      <>
                        <TableCell className="text-right tabular-nums">{fmtInt(p.runs)}</TableCell>
                        <TableCell className="text-right tabular-nums text-label">{fmtInt(p.skipped)}</TableCell>
                        <TableCell
                          className={cn("text-right tabular-nums", p.errors > 0 && "text-tone-red")}
                          title={p.runs ? `${(errRate * 100).toFixed(1)}% of runs` : undefined}
                        >
                          {fmtInt(p.errors)}
                        </TableCell>
                        <TableCell className="text-right tabular-nums">{fmtInt(p.findings)}</TableCell>
                        <TableCell className="text-right tabular-nums">{fmtInt(p.score_total)}</TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">{p.runs ? fmtMs(p.duration_ms_p50) : "-"}</TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">{p.runs ? fmtMs(p.duration_ms_p95) : "-"}</TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          {m.tokens_in !== undefined || m.tokens_out !== undefined
                            ? `${fmtInt(m.tokens_in ?? 0)} / ${fmtInt(m.tokens_out ?? 0)}`
                            : "-"}
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs tabular-nums">
                          {m.cost_usd !== undefined ? fmtUsd(m.cost_usd) : "-"}
                        </TableCell>
                      </>
                    ) : (
                      <>
                        <TableCell className="text-right font-mono text-xs">{fmtMs(c?.timeout_ms)}</TableCell>
                        <TableCell className="font-mono text-xs">{c?.on_error || "-"}</TableCell>
                        <TableCell className="max-w-md font-mono text-xs break-words whitespace-normal">
                          {c?.when || <span className="text-muted-foreground">always</span>}
                        </TableCell>
                        <TableCell>
                          {c?.allow_blocking ? <Chip tone="red">yes</Chip> : <span className="text-muted-foreground">no</span>}
                        </TableCell>
                        <TableCell className="text-right font-mono text-xs">{c?.max_score || "-"}</TableCell>
                      </>
                    )}
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
        </>
      )}
    </Page>
  )
}
