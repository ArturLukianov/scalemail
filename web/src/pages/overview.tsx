import type * as React from "react"
import { Link } from "react-router"
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts"
import {
  ArchiveIcon,
  ArrowDownToLineIcon,
  ArrowUpFromLineIcon,
  BarChart3Icon,
  BotIcon,
  CoinsIcon,
  GaugeIcon,
  ListChecksIcon,
  MailIcon,
  ScaleIcon,
  TimerIcon,
} from "lucide-react"
import type { TFunction } from "i18next"
import { useTranslation } from "react-i18next"

import { DISPOSITIONS, type Disposition, type Overview, type Window } from "@/api/client"
import { useOverview } from "@/api/hooks"
import { Page, PageHeader, StatTile } from "@/components/page"
import { ProblemsCard, TopCampaignsCard } from "@/components/overview-cards"
import { EmptyState, ErrorState, LoadingBlock } from "@/components/states"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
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
import { fmtDate, fmtInt, fmtMs, fmtPct, fmtShortTime, fmtUsd } from "@/lib/format"
import { DISP_TONE, TONE_TEXT } from "@/lib/tones"

const DISP_COLOR: Record<Disposition, string> = {
  accept: "var(--disp-accept)",
  tag: "var(--disp-tag)",
  quarantine: "var(--disp-quarantine)",
  reject: "var(--disp-reject)",
  tempfail: "var(--disp-tempfail)",
}

function chartConfig(t: TFunction): ChartConfig {
  return Object.fromEntries(DISPOSITIONS.map((d) => [d, { label: t(`disposition.${d}`), color: DISP_COLOR[d] }]))
}

const DISP_BG: Record<Disposition, string> = {
  accept: "bg-disp-accept",
  tag: "bg-disp-tag",
  quarantine: "bg-disp-quarantine",
  reject: "bg-disp-reject",
  tempfail: "bg-disp-tempfail",
}

function share(t: TFunction, n: number, total: number) {
  return total ? t("overview.share", { pct: fmtPct(n, total) }) : t("overview.noMessages")
}

function SectionTitle({ children }: { children: React.ReactNode }) {
  return <h2 className="text-lg font-medium text-subtle">{children}</h2>
}

function tickFor(win: Window) {
  return (iso: string) => {
    if (win === "1h" || win === "24h") return fmtDate(iso, { hour: "2-digit", minute: "2-digit", hour12: false })
    if (win === "7d") return fmtDate(iso, { weekday: "short", hour: "2-digit", hour12: false })
    return fmtDate(iso, { month: "short", day: "numeric" })
  }
}

function Verdicts({ o }: { o: Overview }) {
  const { t } = useTranslation()
  const total = Math.max(1, o.total)
  return (
    <Card className="flex h-full flex-col">
      <CardHeader title={t("overview.byDisposition")} icon={ScaleIcon} />
      <CardContent className="flex flex-1 flex-col gap-4">
        <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-muted" aria-hidden>
          {DISPOSITIONS.map((d) => {
            const n = o.by_disposition[d] ?? 0
            // Width via the style prop (CSSOM), which the CSP allows.
            return n ? <div key={d} className={DISP_BG[d]} style={{ width: `${(n / total) * 100}%` }} /> : null
          })}
        </div>
        <ul className="flex flex-col">
          {DISPOSITIONS.map((d) => {
            const n = o.by_disposition[d] ?? 0
            return (
              <li key={d}>
                <Link
                  to={`/messages?disposition=${d}`}
                  className="group grid grid-cols-[auto_1fr_auto_4rem] items-center gap-3 rounded-md px-2 py-1.5 text-sm hover:bg-row-hover"
                >
                  <span className={`size-2.5 rounded-full ${DISP_BG[d]}`} />
                  <span className={`min-w-0 truncate first-letter:uppercase ${TONE_TEXT[DISP_TONE[d]]}`}>
                    {t(`disposition.${d}`)}
                  </span>
                  <span className="text-xl tabular-nums">{fmtInt(n)}</span>
                  <span className="text-right text-xs text-muted-foreground tabular-nums">
                    {o.total ? fmtPct(n, total) : "-"}
                  </span>
                </Link>
              </li>
            )
          })}
        </ul>
      </CardContent>
    </Card>
  )
}

function TopRules({ o }: { o: Overview }) {
  const { t } = useTranslation()
  const max = Math.max(...o.top_rules.map((r) => r.count), 1)
  return (
    <Card className="flex h-full flex-col">
      <CardHeader
        title={t("overview.topRules")}
        icon={ListChecksIcon}
        action={
          <Link to="/rules" className="text-xs text-muted-foreground hover:text-foreground">
            {t("overview.allRules")}
          </Link>
        }
      />
      <CardContent className="flex-1">
        {!o.top_rules.length ? (
          <EmptyState title={t("overview.noRuleFired")} className="h-full py-8">
            {t("overview.noRuleFiredText")}
          </EmptyState>
        ) : (
          <ol className="flex flex-col gap-1">
            {o.top_rules.map((r, i) => (
              <li key={r.rule_id}>
                <Link
                  to={`/rules?rule=${encodeURIComponent(r.rule_id)}`}
                  className="group grid grid-cols-[1.25rem_1fr_3.5rem] items-center gap-2 rounded-md px-1 py-1 hover:bg-row-hover"
                  title={t("overview.showRule")}
                >
                  <span className="text-xs text-muted-foreground tabular-nums">{i + 1}</span>
                  <div className="relative h-7 overflow-hidden rounded bg-head">
                    <div
                      className="absolute inset-y-0 left-0 rounded bg-brand/20"
                      style={{ width: `${(r.count / max) * 100}%` }}
                    />
                    <span className="relative truncate px-2 font-mono text-xs leading-7">{r.rule_id}</span>
                  </div>
                  <span className="text-right text-sm tabular-nums">{fmtInt(r.count)}</span>
                </Link>
              </li>
            ))}
          </ol>
        )}
      </CardContent>
    </Card>
  )
}

export function OverviewPage() {
  const { t } = useTranslation()
  const [win, setWindow] = useWindow()
  const q = useOverview(win)
  const phrase = t(`window.phrase.${win}`)

  const header = (
    <PageHeader
      title={t("overview.title")}
      description={
        q.isFetching && q.data
          ? t("overview.descriptionRefreshing", { window: phrase })
          : t("overview.description", { window: phrase })
      }
      actions={<WindowPicker value={win} onChange={setWindow} />}
    />
  )

  if (q.isPending) {
    return (
      <Page>
        {header}
        <div className="grid gap-6 lg:grid-cols-3">
          <LoadingBlock className="h-72" />
          <LoadingBlock className="h-72" />
          <LoadingBlock className="h-72" />
        </div>
        <LoadingBlock className="h-80" />
      </Page>
    )
  }
  if (q.isError) {
    return (
      <Page>
        {header}
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    )
  }

  const o = q.data
  const series = o.series.map((b) => ({ t: b.t, ...b.counts }))
  const tick = tickFor(win)

  return (
    <Page>
      {header}
      <ProblemsCard />
      <TopCampaignsCard win={win} />
      <div className="grid gap-6 xl:grid-cols-3">
        <section className="flex flex-col gap-3">
          <SectionTitle>{t("overview.traffic")}</SectionTitle>
          <div className="grid flex-1 auto-rows-fr grid-cols-2 gap-4 lg:grid-cols-4 xl:grid-cols-2">
            <StatTile icon={MailIcon} label={t("overview.messages")} value={fmtInt(o.total)} sub={phrase} to="/messages" />
            <StatTile
              icon={ArchiveIcon}
              label={t("overview.held")}
              value={fmtInt(o.quarantine_held)}
              sub={t("overview.inQuarantine")}
              to="/quarantine"
            />
            <StatTile
              icon={ArrowDownToLineIcon}
              label={t("overview.inbound")}
              value={fmtInt(o.by_direction.inbound ?? 0)}
              sub={share(t, o.by_direction.inbound ?? 0, o.total)}
              to="/messages?direction=inbound"
            />
            <StatTile
              icon={ArrowUpFromLineIcon}
              label={t("overview.outbound")}
              value={fmtInt(o.by_direction.outbound ?? 0)}
              sub={share(t, o.by_direction.outbound ?? 0, o.total)}
              to="/messages?direction=outbound"
            />
          </div>
        </section>
        <section className="flex flex-col gap-3">
          <SectionTitle>{t("overview.verdicts")}</SectionTitle>
          <div className="flex-1">
            <Verdicts o={o} />
          </div>
        </section>
        <section className="flex flex-col gap-3">
          <SectionTitle>{t("overview.costSpeed")}</SectionTitle>
          <div className="grid flex-1 auto-rows-fr grid-cols-2 gap-4 lg:grid-cols-4 xl:grid-cols-2">
            <StatTile icon={BotIcon} label={t("overview.llmCalls")} value={fmtInt(o.llm_calls ?? 0)} sub={t("overview.noCacheHits")} />
            <StatTile icon={CoinsIcon} label={t("overview.llmCost")} value={fmtUsd(o.llm_cost_usd ?? 0)} sub={phrase} />
            <StatTile icon={TimerIcon} label={t("overview.p50")} value={fmtMs(o.latency_ms_p50)} sub={t("overview.wholePipeline")} />
            <StatTile icon={GaugeIcon} label={t("overview.p95")} value={fmtMs(o.latency_ms_p95)} sub={t("overview.wholePipeline")} />
          </div>
        </section>
      </div>

      <section className="flex flex-col gap-3">
        <SectionTitle>{t("overview.activity")}</SectionTitle>
        <div className="grid gap-6 xl:grid-cols-3">
          <Card className="xl:col-span-2">
            <CardHeader title={t("overview.overTime")} icon={BarChart3Icon}>
              <span className="text-xs text-muted-foreground">{t("overview.byVerdict")}</span>
            </CardHeader>
            <CardContent>
              {o.total === 0 ? (
                <EmptyState title={t("overview.noMail")} className="h-72">
                  {t("overview.noMailText", { window: phrase })}
                </EmptyState>
              ) : (
                <ChartContainer config={chartConfig(t)} className="aspect-auto h-72 w-full">

                  <BarChart data={series} margin={{ left: -12, right: 4, top: 8 }}>
                    <CartesianGrid vertical={false} stroke="var(--chart-grid)" />
                    <XAxis
                      dataKey="t"
                      tickLine={false}
                      axisLine={false}
                      tickMargin={8}
                      minTickGap={28}
                      tickFormatter={tick}
                    />
                    <YAxis tickLine={false} axisLine={false} allowDecimals={false} width={40} />
                    <ChartTooltip
                      content={
                        <ChartTooltipContent
                          labelFormatter={(_, p) => fmtShortTime(String(p?.[0]?.payload?.t ?? ""))}
                        />
                      }
                    />
                    <ChartLegend content={<ChartLegendContent />} />
                    {DISPOSITIONS.map((d, i) => (
                      <Bar
                        key={d}
                        dataKey={d}
                        stackId="a"
                        fill={`var(--color-${d})`}
                        radius={i === DISPOSITIONS.length - 1 ? [3, 3, 0, 0] : 0}
                        isAnimationActive={false}
                      />
                    ))}
                  </BarChart>
                </ChartContainer>
              )}
            </CardContent>
          </Card>
          <TopRules o={o} />
        </div>
      </section>
    </Page>
  )
}
