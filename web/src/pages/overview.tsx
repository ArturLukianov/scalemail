import type * as React from "react"
import { Link } from "react-router"
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts"

import { DISPOSITIONS, type Disposition, type Overview, type Window } from "@/api/client"
import { useOverview } from "@/api/hooks"
import { DispositionBadge } from "@/components/badges"
import { EmptyState, ErrorState, LoadingBlock } from "@/components/states"
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card"
import {
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart"
import { WindowPicker } from "@/components/window-picker"
import { useWindow } from "@/hooks/use-window"
import { fmtInt, fmtMs, fmtShortTime, fmtUsd } from "@/lib/format"

const chartConfig = {
  accept: { label: "accept", color: "var(--disp-accept)" },
  tag: { label: "tag", color: "var(--disp-tag)" },
  quarantine: { label: "quarantine", color: "var(--disp-quarantine)" },
  reject: { label: "reject", color: "var(--disp-reject)" },
  tempfail: { label: "tempfail", color: "var(--disp-tempfail)" },
} satisfies ChartConfig

const DISP_BG: Record<Disposition, string> = {
  accept: "bg-disp-accept",
  tag: "bg-disp-tag",
  quarantine: "bg-disp-quarantine",
  reject: "bg-disp-reject",
  tempfail: "bg-disp-tempfail",
}

function Stat({
  title,
  value,
  sub,
  to,
}: {
  title: string
  value: React.ReactNode
  sub?: React.ReactNode
  to?: string
}) {
  const body = (
    <Card size="sm" className="h-full gap-1 transition-colors hover:bg-muted/30">
      <CardHeader>
        <CardDescription className="text-xs">{title}</CardDescription>
      </CardHeader>
      <CardContent>
        <div className="font-mono text-2xl font-semibold tabular-nums">{value}</div>
        {sub && <div className="mt-0.5 text-xs text-muted-foreground">{sub}</div>}
      </CardContent>
    </Card>
  )
  return to ? (
    <Link to={to} className="block">
      {body}
    </Link>
  ) : (
    body
  )
}

function tickFor(win: Window) {
  return (iso: string) => {
    const d = new Date(iso)
    if (win === "1h" || win === "24h")
      return d.toLocaleTimeString(undefined, { hour: "2-digit", minute: "2-digit", hour12: false })
    if (win === "7d") return d.toLocaleDateString(undefined, { weekday: "short", hour: "2-digit", hour12: false })
    return d.toLocaleDateString(undefined, { month: "short", day: "numeric" })
  }
}

function DispositionBreakdown({ o }: { o: Overview }) {
  const total = Math.max(1, o.total)
  return (
    <div className="flex flex-col gap-3">
      <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-muted" aria-hidden>
        {DISPOSITIONS.map((d) => {
          const n = o.by_disposition[d] ?? 0
          // Width via the style prop (CSSOM), which the CSP allows.
          return n ? <div key={d} className={DISP_BG[d]} style={{ width: `${(n / total) * 100}%` }} /> : null
        })}
      </div>
      <dl className="grid grid-cols-[auto_1fr_auto] items-center gap-x-3 gap-y-1.5 text-xs">
        {DISPOSITIONS.map((d) => {
          const n = o.by_disposition[d] ?? 0
          return (
            <div key={d} className="contents">
              <dt>
                <Link to={`/messages?disposition=${d}`}>
                  <DispositionBadge value={d} />
                </Link>
              </dt>
              <dd className="text-muted-foreground">{o.total ? `${((n / total) * 100).toFixed(1)}%` : "—"}</dd>
              <dd className="text-right font-mono tabular-nums">{fmtInt(n)}</dd>
            </div>
          )
        })}
      </dl>
      <div className="flex gap-4 border-t pt-2 text-xs text-muted-foreground">
        <span>
          inbound <span className="font-mono text-foreground">{fmtInt(o.by_direction.inbound ?? 0)}</span>
        </span>
        <span>
          outbound <span className="font-mono text-foreground">{fmtInt(o.by_direction.outbound ?? 0)}</span>
        </span>
      </div>
    </div>
  )
}

function TopRules({ o }: { o: Overview }) {
  if (!o.top_rules.length) return <EmptyState title="No rule fired in this window" />
  const max = Math.max(...o.top_rules.map((r) => r.count), 1)
  return (
    <ol className="flex flex-col gap-1.5 text-xs">
      {o.top_rules.map((r) => (
        <li key={r.rule_id}>
          <Link
            to={`/messages?rule=${encodeURIComponent(r.rule_id)}`}
            className="group grid grid-cols-[1fr_3rem] items-center gap-2"
          >
            <div className="relative h-6 overflow-hidden rounded bg-muted/50">
              <div className="absolute inset-y-0 left-0 bg-primary/15" style={{ width: `${(r.count / max) * 100}%` }} />
              <span className="relative px-2 font-mono leading-6 group-hover:underline">{r.rule_id}</span>
            </div>
            <span className="text-right font-mono tabular-nums">{fmtInt(r.count)}</span>
          </Link>
        </li>
      ))}
    </ol>
  )
}

export function OverviewPage() {
  const [win, setWindow] = useWindow()
  const q = useOverview(win)

  const header = (
    <div className="flex items-center gap-2">
      <span className="text-xs text-muted-foreground">
        {q.data ? `Last ${win}` : ""}
        {q.isFetching && q.data ? " · refreshing" : ""}
      </span>
      <div className="ml-auto">
        <WindowPicker value={win} onChange={setWindow} />
      </div>
    </div>
  )

  if (q.isPending) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
          {Array.from({ length: 5 }, (_, i) => (
            <LoadingBlock key={i} className="h-24" />
          ))}
        </div>
        <LoadingBlock className="h-72" />
      </div>
    )
  }
  if (q.isError) {
    return (
      <div className="flex flex-col gap-4">
        {header}
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </div>
    )
  }

  const o = q.data
  const series = o.series.map((b) => ({ t: b.t, ...b.counts }))
  const tick = tickFor(win)

  return (
    <div className="flex flex-col gap-4">
      {header}
      <div className="grid grid-cols-2 gap-4 lg:grid-cols-5">
        <Stat title="Messages" value={fmtInt(o.total)} sub={`in the last ${win}`} to="/messages" />
        <Stat
          title="Held in quarantine"
          value={fmtInt(o.quarantine_held)}
          sub="now, any age"
          to="/quarantine"
        />
        <Stat title="LLM calls" value={fmtInt(o.llm_calls ?? 0)} sub="excluding cache hits" />
        <Stat title="LLM cost" value={fmtUsd(o.llm_cost_usd ?? 0)} sub={`in the last ${win}`} />
        <Stat
          title="Pipeline latency p50"
          value={fmtMs(o.latency_ms_p50)}
          sub={<>p95 {fmtMs(o.latency_ms_p95)}</>}
        />
      </div>

      <Card size="sm">
        <CardHeader>
          <CardTitle className="text-sm">Messages over time</CardTitle>
          <CardDescription className="text-xs">by disposition</CardDescription>
        </CardHeader>
        <CardContent>
          {o.total === 0 ? (
            <EmptyState title="No mail in this window" className="h-64">
              Nothing was processed in the last {win}.
            </EmptyState>
          ) : (
            <ChartContainer config={chartConfig} className="aspect-auto h-64 w-full">
              <BarChart data={series} margin={{ left: -16, right: 4, top: 4 }}>
                <CartesianGrid vertical={false} />
                <XAxis dataKey="t" tickLine={false} axisLine={false} tickMargin={6} minTickGap={24} tickFormatter={tick} />
                <YAxis tickLine={false} axisLine={false} allowDecimals={false} width={40} />
                <ChartTooltip
                  content={<ChartTooltipContent labelFormatter={(_, p) => fmtShortTime(String(p?.[0]?.payload?.t ?? ""))} />}
                />
                <ChartLegend content={<ChartLegendContent />} />
                {DISPOSITIONS.map((d, i) => (
                  <Bar
                    key={d}
                    dataKey={d}
                    stackId="a"
                    fill={`var(--color-${d})`}
                    radius={i === DISPOSITIONS.length - 1 ? [2, 2, 0, 0] : 0}
                    isAnimationActive={false}
                  />
                ))}
              </BarChart>
            </ChartContainer>
          )}
        </CardContent>
      </Card>

      <div className="grid gap-4 lg:grid-cols-2">
        <Card size="sm">
          <CardHeader>
            <CardTitle className="text-sm">Dispositions</CardTitle>
          </CardHeader>
          <CardContent>
            <DispositionBreakdown o={o} />
          </CardContent>
        </Card>
        <Card size="sm">
          <CardHeader>
            <CardTitle className="text-sm">Top rules</CardTitle>
            <CardDescription className="text-xs">click a rule for its messages</CardDescription>
          </CardHeader>
          <CardContent>
            <TopRules o={o} />
          </CardContent>
        </Card>
      </div>
    </div>
  )
}
