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
import type { TFunction } from "i18next"
import { useTranslation } from "react-i18next"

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
import { rich, slot } from "@/i18n/rich"
import { fmtDateTime, fmtInt, fmtMs, fmtPct, fmtRelative, fmtUsd } from "@/lib/format"
import type { Tone } from "@/lib/tones"
import { cn } from "@/lib/utils"

type PluginConf = NonNullable<PolicyView["plugins"]>[number]

function Health({ type, enabled, healthy, bare }: { type: string; enabled: boolean; healthy?: boolean; bare?: boolean }) {
  const { t } = useTranslation()
  const [tone, text]: [Tone, string] = !enabled
    ? ["gray", t("plugins.health.disabled")]
    : type !== "grpc"
      ? ["green", t("plugins.health.inProcess")]
      : healthy === undefined
        ? ["gray", t("plugins.health.unknown")]
        : healthy
          ? ["green", t("plugins.health.healthy")]
          : ["red", t("plugins.health.failing")]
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
  return p.runs ? fmtPct(p.errors, p.runs) : "-"
}

const ofRuns = (t: TFunction, p: PluginStats) => t("plugins.ofRuns", { rate: errorRate(p) })

/** One labelled value in a dense grid. */
function Field({ label, children, wide }: { label: string; children: React.ReactNode; wide?: boolean }) {
  return (
    <div className={cn("flex min-h-9 min-w-0 items-center justify-between gap-3 border-b py-1.5", wide && "col-span-full")}>
      <dt className="min-w-0 text-sm text-muted-foreground">{label}</dt>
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
      <span className="truncate text-xs text-muted-foreground" title={label}>
        {label}
      </span>
      <span className={cn("text-xl whitespace-nowrap tabular-nums", tone)}>{value}</span>
      {sub && <span className="text-[11px] text-muted-foreground tabular-nums">{sub}</span>}
    </div>
  )
}

function PluginPanel({ p, conf, pos, win }: { p: PluginStats; conf?: PluginConf; pos?: number; win: Window }) {
  const { t } = useTranslation()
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
          {pos !== undefined && <span className="text-sm text-muted-foreground">{t("plugins.position", { n: pos + 1 })}</span>}
        </div>
        <h2 className="flex flex-wrap items-baseline gap-2 font-mono text-xl font-semibold break-all">
          {p.plugin}
          {p.version && <span className="text-sm font-normal text-muted-foreground">v{p.version}</span>}
        </h2>
      </div>

      <Card>
        <CardHeader title={t("plugins.settings")} icon={SettingsIcon} />
        <CardContent>
          {conf ? (
            <dl className="grid gap-x-8 sm:grid-cols-2">
              <Field label={t("plugins.enabled")}>
                {conf.enabled ? <Chip tone="green">{t("common.yes")}</Chip> : <Chip tone="gray">{t("common.no")}</Chip>}
              </Field>
              <Field label={t("plugins.timeout")}>
                <span className="font-mono">{fmtMs(conf.timeout_ms)}</span>
              </Field>
              <Field label={t("plugins.onError")}>
                <span className="font-mono">{conf.on_error || "-"}</span>
              </Field>
              <Field label={t("plugins.mayBlock")}>
                {conf.allow_blocking ? (
                  <Chip tone="red">{t("common.yes")}</Chip>
                ) : (
                  <span className="text-muted-foreground">{t("common.no")}</span>
                )}
              </Field>
              <Field label={t("plugins.maxScore")}>
                <span className="font-mono">{conf.max_score || t("plugins.noCap")}</span>
              </Field>
              <Field label={t("plugins.runsWhen")} wide>
                {conf.when ? (
                  <code className="font-mono text-xs">{conf.when}</code>
                ) : (
                  <span className="text-muted-foreground">{t("plugins.always")}</span>
                )}
              </Field>
            </dl>
          ) : (
            <p className="text-sm text-muted-foreground">{t("plugins.notConfigured")}</p>
          )}
        </CardContent>
      </Card>

      <Card>
        <CardHeader title={t("plugins.activity")} icon={ActivityIcon}>
          <span className="text-xs text-muted-foreground">{t(`window.phrase.${win}`)}</span>
        </CardHeader>
        <CardContent>
          <div className="grid grid-cols-[repeat(auto-fill,minmax(8rem,1fr))] gap-2">
            <Metric label={t("plugins.runs")} value={fmtInt(p.runs)} />
            <Metric label={t("plugins.skipped")} value={fmtInt(p.skipped)} />
            <Metric
              label={t("plugins.errors")}
              value={fmtInt(p.errors)}
              sub={ofRuns(t, p)}
              tone={p.errors ? "text-tone-red" : undefined}
            />
            <Metric label={t("plugins.findings")} value={fmtInt(p.findings ?? 0)} />
            <Metric label={t("plugins.scoreAdded")} value={fmtInt(p.score_total ?? 0)} />
            <Metric label="p50" value={p.runs ? fmtMs(p.duration_ms_p50) : "-"} />
            <Metric label="p95" value={p.runs ? fmtMs(p.duration_ms_p95) : "-"} />
            {hasTokens(p) && (
              <Metric label={t("plugins.tokens")} value={`${fmtInt(m.tokens_in ?? 0)} / ${fmtInt(m.tokens_out ?? 0)}`} />
            )}
            {m.cost_usd !== undefined && <Metric label={t("plugins.cost")} value={fmtUsd(m.cost_usd)} />}
          </div>
        </CardContent>
      </Card>

      {(p.errors ?? 0) > 0 && (
        <Card>
          <CardHeader title={t("plugins.errors")} icon={TriangleAlertIcon} count={errs.data?.items?.length}>
            <span className="text-xs text-muted-foreground">{t(`window.phrase.${win}`)}</span>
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
                        {t("plugins.last", { time: fmtRelative(e.last_seen) })}
                      </div>
                    </div>
                    <Link
                      to={`/messages?id=${encodeURIComponent(e.message_id)}`}
                      className={buttonVariants({ variant: "outline", size: "xs" })}
                    >
                      {t("plugins.message")} <ArrowRightIcon />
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
          title={t("plugins.rules")}
          icon={ListChecksIcon}
          count={rules.data ? own.length : undefined}
          action={
            <Link
              to={`/rules?plugin=${encodeURIComponent(p.plugin)}&since=${win}`}
              className={buttonVariants({ variant: "outline", size: "xs" })}
            >
              {t("plugins.onRulesPage")} <ArrowRightIcon />
            </Link>
          }
        />
        <CardContent>
          {rules.isPending ? (
            <LoadingBlock className="h-32" />
          ) : rules.isError ? (
            <ErrorState error={rules.error} onRetry={() => void rules.refetch()} />
          ) : !own.length ? (
            <EmptyState title={t("plugins.noRules")} className="py-6">
              {t("plugins.noRulesText")}
            </EmptyState>
          ) : (
            <ul className="flex flex-col divide-y overflow-hidden rounded-lg border bg-row">
              {own.map((r) => (
                <li key={r.id}>
                  <Link
                    to={`/rules?rule=${encodeURIComponent(r.id)}&since=${win}`}
                    className="grid grid-cols-[1fr_auto_3rem] items-center gap-x-3 px-3 py-2 hover:bg-row-hover"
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
                      title={t("plugins.firedInWindow")}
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
  const { t } = useTranslation()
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
          <SidePanel label={t("plugins.plugin")} title={t("plugins.details")} onClose={() => open(undefined)}>
            {openPlugin ? (
              <PluginPanel p={openPlugin} conf={conf.get(openPlugin.plugin)} pos={order.get(openPlugin.plugin)} win={win} />
            ) : q.isPending ? (
              <LoadingBlock />
            ) : (
              <EmptyState title={t("plugins.unknown")}>{t("plugins.unknownText")}</EmptyState>
            )}
          </SidePanel>
        )
      }
    >
      <PageHeader
        crumbs={[{ label: t("nav.overview"), to: "/" }, { label: t("nav.plugins") }]}
        title={t("plugins.title")}
        description={t("plugins.description")}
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
        <EmptyState title={t("plugins.empty")} icon={BlocksIcon}>
          {rich(t("plugins.emptyText", { key: slot("k") }), { k: <code className="font-mono">plugins:</code> })}
        </EmptyState>
      ) : (
        <>
          {wide && (
            <div className="@container">
              <div className="grid grid-cols-2 gap-4 @3xl:grid-cols-4">
                <StatTile
                  icon={BlocksIcon}
                  label={t("plugins.enabledPlugins")}
                  value={`${rows.filter((p) => p.enabled).length} / ${rows.length}`}
                  sub={t("plugins.inConfig")}
                />
                <StatTile icon={ActivityIcon} label={t("plugins.runs")} value={fmtInt(runs)} sub={t("plugins.allPlugins")} />
                <StatTile
                  icon={TriangleAlertIcon}
                  label={t("plugins.errors")}
                  value={fmtInt(errors)}
                  sub={runs ? t("plugins.ofRuns", { rate: fmtPct(errors, runs) }) : t("plugins.noRuns")}
                  tone={errors ? "text-tone-red" : undefined}
                />
                <StatTile
                  icon={cost ? CoinsIcon : TimerIcon}
                  label={cost ? t("plugins.cost") : t("plugins.slowest")}
                  value={cost ? fmtUsd(cost) : fmtMs(slowest)}
                  sub={t(`window.phrase.${win}`)}
                />
              </div>
            </div>
          )}
          <Table>
            <TableHeader>
              <tr>
                {wide && <TableHead className="w-10 text-right">#</TableHead>}
                <TableHead>{t("plugins.col.plugin")}</TableHead>
                {wide && <TableHead>{t("plugins.col.phase")}</TableHead>}
                <TableHead>{t("plugins.col.health")}</TableHead>
                {wide && <TableHead className="text-right">{t("plugins.col.runs")}</TableHead>}
                {wide && <TableHead className="text-right">{t("plugins.col.skipped")}</TableHead>}
                <TableHead className="text-right">{t("plugins.col.errors")}</TableHead>
                {wide && <TableHead className="text-right">{t("plugins.col.findings")}</TableHead>}
                {wide && <TableHead className="text-right">{t("plugins.col.score")}</TableHead>}
                {wide && <TableHead className="text-right">p50</TableHead>}
                <TableHead className="text-right">p95</TableHead>
                {wide && tokens && <TableHead className="text-right">{t("plugins.col.tokens")}</TableHead>}
                {wide && costs && <TableHead className="text-right">{t("plugins.col.cost")}</TableHead>}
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
                      title={p.runs ? ofRuns(t, p) : undefined}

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
