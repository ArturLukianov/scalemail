import * as React from "react"
import { Link } from "react-router"
import {
  ActivityIcon,
  ArrowRightIcon,
  BlocksIcon,
  CoinsIcon,
  ListChecksIcon,
  SettingsIcon,
  TimerIcon,
  TriangleAlertIcon,
} from "lucide-react"

import type { PluginStats, PolicyView, Window } from "@/api/client"
import { usePluginErrors, usePluginStats, usePolicy, useRules } from "@/api/hooks"
import { Chip, SeverityBadge, StatusDot } from "@/components/badges"
import { RefreshButton } from "@/components/filters"
import { Page, PageHeader, SidePanel, StatTile } from "@/components/page"
import { EmptyState, ErrorState, LoadingBlock, LoadingRows } from "@/components/states"
import { buttonVariants } from "@/components/ui/button"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { WindowPicker } from "@/components/window-picker"
import { useHotkeys } from "@/hooks/use-hotkeys"
import { useOpenItem } from "@/hooks/use-param"
import { useWindow } from "@/hooks/use-window"
import { fmtDateTime, fmtInt, fmtMs, fmtRelative, fmtUsd, WINDOW_TEXT } from "@/lib/format"
import type { Tone } from "@/lib/tones"
import { cn } from "@/lib/utils"

type PluginConf = NonNullable<PolicyView["plugins"]>[number]

function Health({ type, enabled, healthy, bare }: { type: string; enabled: boolean; healthy?: boolean; bare?: boolean }) {
  const [tone, text]: [Tone, string] = !enabled
    ? ["gray", "disabled"]
    : type !== "grpc"
      ? ["green", "in process"]
      : healthy === undefined
        ? ["gray", "unknown"]
        : healthy
          ? ["green", "healthy"]
          : ["red", "failing"]
  // Beside the side panel only the dot is shown; the word stays for screen readers and as a tooltip.
  return (
    <span title={bare ? text : undefined}>
      <StatusDot tone={tone}>{bare ? <span className="sr-only">{text}</span> : text}</StatusDot>
    </span>
  )
}

const PHASE_ORDER = ["extract", "normalize", "cheap", "network", "expensive"]

function hasTokens(p: PluginStats) {
  return p.metrics_sum?.tokens_in !== undefined || p.metrics_sum?.tokens_out !== undefined
}

function errorRate(p: PluginStats) {
  return p.runs ? `${((p.errors / p.runs) * 100).toFixed(1)}%` : "-"
}

/** One labelled value in a dense grid. */
function Field({ label, children, wide }: { label: string; children: React.ReactNode; wide?: boolean }) {
  return (
    <div className={cn("flex min-h-9 min-w-0 items-center justify-between gap-3 border-b py-1.5", wide && "col-span-full")}>
      <dt className="shrink-0 text-sm text-muted-foreground">{label}</dt>
      <dd className="min-w-0 text-right text-sm break-words">{children}</dd>
    </div>
  )
}

/** One number in the activity grid. */
function Metric({
  label,
  value,
  sub,
  tone,
}: {
  label: string
  value: React.ReactNode
  sub?: React.ReactNode
  tone?: string
}) {
  return (
    <div className="flex min-w-0 flex-col gap-0.5 rounded-md border px-3 py-2">
      <span className="text-xs text-muted-foreground">{label}</span>
      <span className={cn("text-xl whitespace-nowrap tabular-nums", tone)}>{value}</span>
      {sub && <span className="text-[11px] text-muted-foreground tabular-nums">{sub}</span>}
    </div>
  )
}

function PluginPanel({ p, conf, pos, win }: { p: PluginStats; conf?: PluginConf; pos?: number; win: Window }) {
  const rules = useRules(win)
  const errs = usePluginErrors(p.plugin, win, (p.errors ?? 0) > 0)
  const own = (rules.data?.items ?? [])
    .filter((r) => r.plugin === p.plugin)
    .sort((a, b) => b.count - a.count || a.id.localeCompare(b.id))
  const m = p.metrics_sum ?? {}
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Health type={p.type} enabled={p.enabled} healthy={p.healthy} />
          <Chip tone="gray" className="font-mono text-[11px]">
            {p.type}
          </Chip>
          <Chip tone="blue" className="font-mono text-[11px]">
            {p.phase}
          </Chip>
          {pos !== undefined && <span className="text-sm text-muted-foreground">position {pos + 1}</span>}
        </div>
        <h2 className="flex flex-wrap items-baseline gap-2 font-mono text-xl font-semibold break-all">
          {p.plugin}
          {p.version && <span className="text-sm font-normal text-muted-foreground">v{p.version}</span>}
        </h2>
      </div>

      <Card>
        <CardHeader title="Settings" icon={SettingsIcon} />
        <CardContent>
          {conf ? (
            <dl className="grid gap-x-8 sm:grid-cols-2">
              <Field label="Enabled">
                {conf.enabled ? <Chip tone="green">yes</Chip> : <Chip tone="gray">no</Chip>}
              </Field>
              <Field label="Timeout">
                <span className="font-mono">{fmtMs(conf.timeout_ms)}</span>
              </Field>
              <Field label="On error">
                <span className="font-mono">{conf.on_error || "-"}</span>
              </Field>
              <Field label="May block">
                {conf.allow_blocking ? <Chip tone="red">yes</Chip> : <span className="text-muted-foreground">no</span>}
              </Field>
              <Field label="Max score">
                <span className="font-mono">{conf.max_score || "no cap"}</span>
              </Field>
              <Field label="Runs when" wide>
                {conf.when ? (
                  <code className="font-mono text-xs">{conf.when}</code>
                ) : (
                  <span className="text-muted-foreground">always</span>
                )}
              </Field>
            </dl>
          ) : (
            <p className="text-sm text-muted-foreground">Not in the configuration in force.</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader title="Activity" icon={ActivityIcon}>
          <span className="text-xs text-muted-foreground">{WINDOW_TEXT[win]}</span>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-[repeat(auto-fill,minmax(8rem,1fr))] gap-2">
            <Metric label="Runs" value={fmtInt(p.runs)} />
            <Metric label="Skipped" value={fmtInt(p.skipped)} />
            <Metric
              label="Errors"
              value={fmtInt(p.errors)}
              sub={`${errorRate(p)} of runs`}
              tone={p.errors ? "text-tone-red" : undefined}
            />
            <Metric label="Findings" value={fmtInt(p.findings ?? 0)} />
            <Metric label="Score added" value={fmtInt(p.score_total ?? 0)} />
            <Metric label="p50" value={p.runs ? fmtMs(p.duration_ms_p50) : "-"} />
            <Metric label="p95" value={p.runs ? fmtMs(p.duration_ms_p95) : "-"} />
            {hasTokens(p) && (
              <Metric label="Tokens in / out" value={`${fmtInt(m.tokens_in ?? 0)} / ${fmtInt(m.tokens_out ?? 0)}`} />
            )}
            {m.cost_usd !== undefined && <Metric label="Cost" value={fmtUsd(m.cost_usd)} />}
          </div>
        </CardContent>
      </Card>

      {(p.errors ?? 0) > 0 && (
        <Card>
          <CardHeader title="Errors" icon={TriangleAlertIcon} count={errs.data?.items?.length}>
            <span className="text-xs text-muted-foreground">{WINDOW_TEXT[win]}</span>
          </CardHeader>
          <CardContent>
            {errs.isPending ? (
              <LoadingBlock className="h-20" />
            ) : errs.isError ? (
              <ErrorState error={errs.error} onRetry={() => void errs.refetch()} />
            ) : (
              <ul className="flex flex-col divide-y overflow-hidden rounded-lg border bg-row">
                {(errs.data.items ?? []).map((e) => (
                  <li key={e.error} className="flex items-start gap-3 px-3 py-2">
                    <span className="mt-0.5 min-w-8 rounded bg-tone-red-bg px-1.5 text-center font-mono text-xs text-tone-red tabular-nums">
                      {fmtInt(e.count)}
                    </span>
                    <div className="min-w-0 flex-1">
                      <div className="font-mono text-xs break-words">{e.error}</div>
                      <div className="mt-0.5 text-[11px] text-muted-foreground" title={fmtDateTime(e.last_seen)}>
                        last {fmtRelative(e.last_seen)}
                      </div>
                    </div>
                    <Link
                      to={`/messages?id=${encodeURIComponent(e.message_id)}`}
                      className={buttonVariants({ variant: "outline", size: "xs" })}
                    >
                      Message <ArrowRightIcon />
                    </Link>
                  </li>
                ))}
              </ul>
            )}
          </CardContent>
        </Card>
      )}

      <Card>
        <CardHeader
          title="Rules"
          icon={ListChecksIcon}
          count={rules.data ? own.length : undefined}
          action={
            <Link
              to={`/rules?plugin=${encodeURIComponent(p.plugin)}&since=${win}`}
              className={buttonVariants({ variant: "outline", size: "xs" })}
            >
              On the Rules page <ArrowRightIcon />
            </Link>
          }
        />
        <CardContent>
          {rules.isPending ? (
            <LoadingBlock className="h-32" />
          ) : rules.isError ? (
            <ErrorState error={rules.error} onRetry={() => void rules.refetch()} />
          ) : !own.length ? (
            <EmptyState title="No rules" className="py-6">
              This plugin declares no rules and none of its findings are stored.
            </EmptyState>
          ) : (
            <ul className="flex flex-col divide-y overflow-hidden rounded-lg border bg-row">
              {own.map((r) => (
                <li key={r.id}>
                  <Link
                    to={`/rules?rule=${encodeURIComponent(r.id)}&since=${win}`}
                    className="grid grid-cols-[1fr_5.5rem_3rem] items-center gap-x-3 px-3 py-2 hover:bg-row-hover"
                  >
                    <span className="flex min-w-0 flex-col">
                      <span className={cn("truncate font-mono text-[13px] font-semibold", !r.count && "text-muted-foreground")}>
                        {r.id}
                      </span>
                      {r.description && <span className="truncate text-xs text-label">{r.description}</span>}
                    </span>
                    <span className="justify-self-start">
                      <SeverityBadge value={r.default_severity} />
                    </span>
                    <span
                      className={cn("text-right tabular-nums", !r.count && "text-muted-foreground")}
                      title="Fired in this window"
                    >
                      {fmtInt(r.count)}
                    </span>
                  </Link>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

export function PluginsPage() {
  const [win, setWin] = useWindow()
  const q = usePluginStats(win)
  const policy = usePolicy()
  const { openId, open } = useOpenItem("plugin")
  const [cursor, setCursor] = React.useState(-1)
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
  const tokens = rows.some(hasTokens)
  const costs = rows.some((p) => p.metrics_sum?.cost_usd !== undefined)
  const wide = !openId

  const openPlugin = openId ? rows.find((p) => p.plugin === openId) : undefined
  const openIdx = openId ? rows.findIndex((p) => p.plugin === openId) : -1
  const cur = openId ? openIdx : cursor
  const move = (d: number) => {
    if (!rows.length) return
    const n = Math.max(0, Math.min(rows.length - 1, cur + d))
    if (openId) open(rows[n].plugin)
    else setCursor(n)
    document.getElementById(`plugin-${rows[n].plugin}`)?.scrollIntoView({ block: "nearest" })
  }
  useHotkeys({
    j: () => move(1),
    k: () => move(-1),
    Enter: () => rows[cur] && open(rows[cur].plugin),
  })

  return (
    <Page
      aside={
        openId && (
          <SidePanel label="Plugin" title="Plugin details" onClose={() => open(undefined)}>
            {openPlugin ? (
              <PluginPanel p={openPlugin} conf={conf.get(openPlugin.plugin)} pos={order.get(openPlugin.plugin)} win={win} />
            ) : q.isPending ? (
              <LoadingBlock />
            ) : (
              <EmptyState title="Unknown plugin">No configured plugin has this name.</EmptyState>
            )}
          </SidePanel>
        )
      }
    >
      <PageHeader
        crumbs={[{ label: "Overview", to: "/" }, { label: "Plugins" }]}
        title="Plugins"
        description="The pipeline in configuration order."
        actions={
          <>
            <WindowPicker value={win} onChange={setWin} />
            <RefreshButton keys={[["plugin-stats"], ["rules"]]} />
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
          {wide && (
            <div className="@container">
              <div className="grid grid-cols-2 gap-4 @3xl:grid-cols-4">
                <StatTile
                  icon={BlocksIcon}
                  label="Enabled plugins"
                  value={`${rows.filter((p) => p.enabled).length} / ${rows.length}`}
                  sub="in the configuration"
                />
                <StatTile icon={ActivityIcon} label="Runs" value={fmtInt(runs)} sub="all plugins" />
                <StatTile
                  icon={TriangleAlertIcon}
                  label="Errors"
                  value={fmtInt(errors)}
                  sub={runs ? `${((errors / runs) * 100).toFixed(1)}% of runs` : "no runs"}
                  tone={errors ? "text-tone-red" : undefined}
                />
                <StatTile
                  icon={cost ? CoinsIcon : TimerIcon}
                  label={cost ? "Cost" : "Slowest p95"}
                  value={cost ? fmtUsd(cost) : fmtMs(slowest)}
                  sub={WINDOW_TEXT[win]}
                />
              </div>
            </div>
          )}
          <Table>
            <TableHeader>
              <tr>
                {wide && <TableHead className="w-10 text-right">#</TableHead>}
                <TableHead>Plugin</TableHead>
                {wide && <TableHead>Phase</TableHead>}
                <TableHead>Health</TableHead>
                {wide && <TableHead className="text-right">Runs</TableHead>}
                {wide && <TableHead className="text-right">Skipped</TableHead>}
                <TableHead className="text-right">Errors</TableHead>
                {wide && <TableHead className="text-right">Findings</TableHead>}
                {wide && <TableHead className="text-right">Score</TableHead>}
                {wide && <TableHead className="text-right">p50</TableHead>}
                <TableHead className="text-right">p95</TableHead>
                {wide && tokens && <TableHead className="text-right">Tokens in/out</TableHead>}
                {wide && costs && <TableHead className="text-right">Cost</TableHead>}
              </tr>
            </TableHeader>
            <TableBody>
              {rows.map((p, i) => {
                const m = p.metrics_sum ?? {}
                const isOpen = p.plugin === openId
                return (
                  <TableRow
                    key={p.plugin}
                    id={`plugin-${p.plugin}`}
                    className={cn(
                      "cursor-pointer",
                      !p.enabled && "text-muted-foreground",
                      cur === i && "[&>td:first-child]:shadow-[inset_3px_0_0_var(--active)]",
                      isOpen && "[&>td]:bg-active/[0.07]"
                    )}
                    data-state={cur === i || isOpen ? "selected" : undefined}
                    onClick={() => open(p.plugin)}
                  >
                    {wide && (
                      <TableCell className="text-right font-mono text-xs text-muted-foreground">
                        {order.has(p.plugin) ? (order.get(p.plugin) ?? 0) + 1 : "-"}
                      </TableCell>
                    )}
                    <TableCell className="whitespace-nowrap">
                      <span className="font-mono font-semibold">{p.plugin}</span>
                      {wide && p.version && <span className="ml-1.5 font-mono text-xs text-muted-foreground">v{p.version}</span>}
                      {wide && (
                        <Chip tone="gray" className="ml-2 h-5 px-1.5 font-mono text-[11px]">
                          {p.type}
                        </Chip>
                      )}
                    </TableCell>
                    {wide && <TableCell>{p.phase}</TableCell>}
                    <TableCell className="whitespace-nowrap">
                      <Health type={p.type} enabled={p.enabled} healthy={p.healthy} bare={!wide} />
                    </TableCell>
                    {wide && <TableCell className="text-right tabular-nums">{fmtInt(p.runs)}</TableCell>}
                    {wide && <TableCell className="text-right tabular-nums text-label">{fmtInt(p.skipped)}</TableCell>}
                    <TableCell
                      className={cn("text-right tabular-nums", p.errors > 0 && "text-tone-red")}
                      title={p.runs ? `${errorRate(p)} of runs` : undefined}
                    >
                      {fmtInt(p.errors)}
                    </TableCell>
                    {wide && <TableCell className="text-right tabular-nums">{fmtInt(p.findings ?? 0)}</TableCell>}
                    {wide && <TableCell className="text-right tabular-nums">{fmtInt(p.score_total ?? 0)}</TableCell>}
                    {wide && (
                      <TableCell className="text-right font-mono text-xs whitespace-nowrap tabular-nums">
                        {p.runs ? fmtMs(p.duration_ms_p50) : "-"}
                      </TableCell>
                    )}
                    <TableCell className="text-right font-mono text-xs whitespace-nowrap tabular-nums">
                      {p.runs ? fmtMs(p.duration_ms_p95) : "-"}
                    </TableCell>
                    {wide && tokens && (
                      <TableCell className="text-right font-mono text-xs whitespace-nowrap tabular-nums">
                        {hasTokens(p) ? `${fmtInt(m.tokens_in ?? 0)} / ${fmtInt(m.tokens_out ?? 0)}` : "-"}
                      </TableCell>
                    )}
                    {wide && costs && (
                      <TableCell className="text-right font-mono text-xs whitespace-nowrap tabular-nums">
                        {m.cost_usd !== undefined ? fmtUsd(m.cost_usd) : "-"}
                      </TableCell>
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
