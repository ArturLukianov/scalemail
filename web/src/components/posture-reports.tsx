import type * as React from "react"
import type { TFunction } from "i18next"
import { useTranslation } from "react-i18next"
import { Bar, BarChart, CartesianGrid, XAxis, YAxis } from "recharts"
import {
  ActivityIcon,
  BarChart3Icon,
  CircleCheckIcon,
  FileTextIcon,
  MailIcon,
  MailXIcon,
  PercentIcon,
  ServerIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  TriangleAlertIcon,
} from "lucide-react"

import { POSTURE_WINDOWS, type PostureReports, type PostureWindow } from "@/api/client"
import { usePostureReports } from "@/api/hooks"
import { Chip } from "@/components/badges"
import { StatTile } from "@/components/page"
import { listClass, Section, Segmented, UnauthBadge } from "@/components/posture-bits"
import { TlsFailuresTable } from "@/components/posture-panels"
import { EmptyState, ErrorState, LoadingRows } from "@/components/states"
import { Button } from "@/components/ui/button"
import {
  ChartContainer,
  ChartLegend,
  ChartLegendContent,
  ChartTooltip,
  ChartTooltipContent,
  type ChartConfig,
} from "@/components/ui/chart"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { fmtDate, fmtInt, fmtPct } from "@/lib/format"
import { cn } from "@/lib/utils"

type Dmarc = PostureReports["dmarc"]
type Tls = PostureReports["tls"]

function chartConfig(t: TFunction): ChartConfig {
  return {
    pass: { label: t("posture.dmarc.pass"), color: "var(--disp-accept)" },
    fail: { label: t("posture.dmarc.failSeries"), color: "var(--disp-reject)" },
  }
}

const dayLabel = (iso: string) => fmtDate(iso, { month: "short", day: "numeric", timeZone: "UTC" })

function Period({ begin, end }: { begin: string; end: string }) {
  return (
    <span className="whitespace-nowrap">
      {dayLabel(begin)} - {dayLabel(end)}
    </span>
  )
}

/** The report window and whatever else sits on the tab's toolbar. */
function Toolbar({ since, setSince, children }: { since: PostureWindow; setSince: (w: PostureWindow) => void; children?: React.ReactNode }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-wrap items-center gap-2">
      <Segmented
        legend={t("posture.window.legend")}
        value={since}
        options={POSTURE_WINDOWS.map((w) => ({ value: w, label: t(`posture.window.${w}`) }))}
        onChange={setSince}
      />
      {children}
    </div>
  )
}

function Toggle({ on, onClick, icon: Icon, children }: { on: boolean; onClick: () => void; icon: React.ComponentType; children: React.ReactNode }) {
  return (
    <Button variant="outline" aria-pressed={on} onClick={onClick} className={cn(on && "border-active bg-active/10 text-active")}>
      <Icon /> {children}
    </Button>
  )
}

function PassChart({ d }: { d: Dmarc }) {
  const { t } = useTranslation()
  return (
    <Section title={t("posture.dmarc.chart")} icon={BarChart3Icon}>
      <ChartContainer config={chartConfig(t)} className="aspect-auto h-56 w-full">
        <BarChart data={d.series} margin={{ left: -12, right: 4, top: 8 }}>
          <CartesianGrid vertical={false} stroke="var(--chart-grid)" />
          <XAxis dataKey="day" tickLine={false} axisLine={false} tickMargin={8} minTickGap={28} tickFormatter={dayLabel} />
          <YAxis tickLine={false} axisLine={false} allowDecimals={false} width={40} />
          <ChartTooltip content={<ChartTooltipContent labelFormatter={(_, p) => dayLabel(String(p?.[0]?.payload?.day ?? ""))} />} />
          <ChartLegend content={<ChartLegendContent />} />
          <Bar dataKey="pass" stackId="a" fill="var(--color-pass)" isAnimationActive={false} />
          <Bar dataKey="fail" stackId="a" fill="var(--color-fail)" radius={[3, 3, 0, 0]} isAnimationActive={false} />
        </BarChart>
      </ChartContainer>
    </Section>
  )
}

export function DmarcTab({
  domain,
  since,
  setSince,
  failing,
  foreign,
  setFilter,
  source,
  report,
  openSource,
  openReport,
}: {
  domain: string
  since: PostureWindow
  setSince: (w: PostureWindow) => void
  failing: boolean
  foreign: boolean
  setFilter: (f: { failing?: boolean; foreign?: boolean }) => void
  source?: string
  report?: string
  openSource: (ip: string) => void
  openReport: (id: string) => void
}) {
  const { t } = useTranslation()
  const q = usePostureReports(domain, since)
  const d = q.data?.dmarc
  const sources = (d?.sources ?? []).filter((s) => (!failing || s.fail > 0) && (!foreign || !s.ours))
  const toolbar = (
    <Toolbar since={since} setSince={setSince}>
      <span className="flex-1" />
      <Toggle on={failing} onClick={() => setFilter({ failing: !failing })} icon={MailXIcon}>
        {t("posture.dmarc.failingOnly")}
      </Toggle>
      <Toggle on={foreign} onClick={() => setFilter({ foreign: !foreign })} icon={ShieldAlertIcon}>
        {t("posture.dmarc.notOurs")}
      </Toggle>
    </Toolbar>
  )
  if (q.isPending) return <LoadingRows rows={6} />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  if (!d || !d.reports) {
    return (
      <div className="flex flex-col gap-4">
        <Toolbar since={since} setSince={setSince} />
        <EmptyState title={t("posture.dmarc.noReports")} icon={ShieldCheckIcon} />
      </div>
    )
  }
  const unauth = d.reports - d.authenticated
  return (
    <div className="flex flex-col gap-4">
      {toolbar}
      <div className="grid grid-cols-[repeat(auto-fit,minmax(11rem,1fr))] gap-3">
        <StatTile icon={MailIcon} label={t("posture.dmarc.messages")} value={fmtInt(d.messages)} />
        <StatTile icon={PercentIcon} label={t("posture.dmarc.passRate")} value={fmtPct(d.pass, d.messages)} />
        <StatTile icon={MailXIcon} label={t("posture.dmarc.fail")} value={fmtInt(d.fail)} tone={d.fail ? "text-tone-red" : undefined} />
        <StatTile icon={FileTextIcon} label={t("posture.dmarc.reports")} value={fmtInt(d.reports)} />
        <StatTile icon={ShieldAlertIcon} label={t("posture.dmarc.unauthenticated")} value={fmtInt(unauth)} tone={unauth ? "text-tone-amber" : undefined} />
      </div>
      {d.series.length > 0 && <PassChart d={d} />}
      <Section title={t("posture.dmarc.sources")} icon={ServerIcon} count={sources.length}>
        {sources.length ? (
          <Table>
            <TableHeader>
              <tr>
                <TableHead>{t("posture.dmarc.col.ip")}</TableHead>
                <TableHead className="w-full">{t("posture.dmarc.col.ptr")}</TableHead>
                <TableHead className="text-right">{t("posture.dmarc.col.messages")}</TableHead>
                <TableHead className="text-right">{t("posture.dmarc.col.pass")}</TableHead>
                <TableHead className="text-right">{t("posture.dmarc.col.fail")}</TableHead>
                <TableHead className="text-right">{t("posture.dmarc.col.dkim")}</TableHead>
                <TableHead className="text-right">{t("posture.dmarc.col.spf")}</TableHead>
                <TableHead className="text-right">{t("posture.dmarc.col.reporters")}</TableHead>
                <TableHead>{t("posture.dmarc.col.disposition")}</TableHead>
              </tr>
            </TableHeader>
            <TableBody>
              {sources.map((s) => (
                <TableRow
                  key={s.ip}
                  data-source={s.ip}
                  className={cn("cursor-pointer", source === s.ip && "[&>td]:bg-active/[0.07]")}
                  data-state={source === s.ip ? "selected" : undefined}
                  onClick={() => openSource(s.ip)}
                >
                  <TableCell className="font-mono text-xs whitespace-nowrap">
                    <span className="inline-flex items-center gap-1.5">
                      {s.ip}
                      {s.ours && (
                        <Chip tone="green" title={t("posture.dmarc.oursTitle")} className="h-5 px-1.5 text-[11px]">
                          <CircleCheckIcon className="size-3" />
                          {t("posture.dmarc.ours")}
                        </Chip>
                      )}
                    </span>
                  </TableCell>
                  <TableCell className="max-w-0 truncate font-mono text-xs text-label" title={s.ptr}>
                    {s.ptr || "-"}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{fmtInt(s.messages)}</TableCell>
                  <TableCell className="text-right tabular-nums">{fmtInt(s.pass)}</TableCell>
                  <TableCell className={cn("text-right tabular-nums", s.fail ? "font-semibold text-tone-red" : "text-muted-foreground")}>
                    {fmtInt(s.fail)}
                  </TableCell>
                  <TableCell className="text-right tabular-nums text-label">{fmtInt(s.dkim_pass)}</TableCell>
                  <TableCell className="text-right tabular-nums text-label">{fmtInt(s.spf_pass)}</TableCell>
                  <TableCell className="text-right tabular-nums text-label">{fmtInt(s.reporters)}</TableCell>
                  <TableCell className="font-mono text-xs">{s.disposition || "-"}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        ) : (
          <span className="text-sm text-muted-foreground">{t("posture.dmarc.noSources")}</span>
        )}
      </Section>
      <Section title={t("posture.dmarc.list")} icon={FileTextIcon} count={d.list.length}>
        <Table>
          <TableHeader>
            <tr>
              <TableHead className="w-full">{t("posture.dmarc.col.org")}</TableHead>
              <TableHead>{t("posture.dmarc.col.reportId")}</TableHead>
              <TableHead>{t("posture.dmarc.col.period")}</TableHead>
              <TableHead className="text-right">{t("posture.dmarc.col.messages")}</TableHead>
              <TableHead className="text-right">{t("posture.dmarc.passRate")}</TableHead>
            </tr>
          </TableHeader>
          <TableBody>
            {d.list.map((r) => (
              <TableRow
                key={r.id}
                data-report={r.id}
                className={cn("cursor-pointer", report === r.id && "[&>td]:bg-active/[0.07]")}
                data-state={report === r.id ? "selected" : undefined}
                onClick={() => openReport(r.id)}
              >
                <TableCell className="max-w-0">
                  <span className="flex min-w-0 items-center gap-1.5">
                    {!r.authenticated && <UnauthBadge />}
                    <span className="truncate" title={r.org}>
                      {r.org}
                    </span>
                  </span>
                </TableCell>
                <TableCell className="max-w-48 truncate font-mono text-xs text-label" title={r.report_id}>
                  {r.report_id}
                </TableCell>
                <TableCell className="text-sm text-label">
                  <Period begin={r.begin} end={r.end} />
                </TableCell>
                <TableCell className="text-right tabular-nums">{fmtInt(r.messages)}</TableCell>
                <TableCell className="text-right tabular-nums">{fmtPct(r.pass, r.messages)}</TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Section>
    </div>
  )
}

function FailureTypes({ tls }: { tls: Tls }) {
  const { t } = useTranslation()
  const max = Math.max(1, ...tls.failure_types.map((f) => f.count))
  return (
    <Section title={t("posture.tls.failureTypes")} icon={TriangleAlertIcon} count={tls.failure_types.length}>
      {tls.failure_types.length ? (
        <ul className={listClass}>
          {tls.failure_types.map((f) => (
            <li key={f.label} className="grid grid-cols-[minmax(0,14rem)_1fr_auto] items-center gap-3 px-3 py-1.5 text-sm">
              <span className="truncate font-mono text-xs" title={f.label}>
                {f.label}
              </span>
              <span className="h-1.5 rounded-full bg-head">
                <span className="block h-full rounded-full bg-tone-red" style={{ width: `${(f.count / max) * 100}%` }} />
              </span>
              <span className="tabular-nums">{fmtInt(f.count)}</span>
            </li>
          ))}
        </ul>
      ) : (
        <span className="text-sm text-muted-foreground">{t("posture.tls.noFailures")}</span>
      )}
    </Section>
  )
}

export function TlsTab({
  domain,
  since,
  setSince,
  report,
  openReport,
}: {
  domain: string
  since: PostureWindow
  setSince: (w: PostureWindow) => void
  report?: string
  openReport: (id: string) => void
}) {
  const { t } = useTranslation()
  const q = usePostureReports(domain, since)
  if (q.isPending) return <LoadingRows rows={6} />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const tls = q.data.tls
  if (!tls.reports) {
    return (
      <div className="flex flex-col gap-4">
        <Toolbar since={since} setSince={setSince} />
        <EmptyState title={t("posture.tls.noReports")} icon={ShieldCheckIcon} />
      </div>
    )
  }
  const sessions = tls.success + tls.failure
  return (
    <div className="flex flex-col gap-4">
      <Toolbar since={since} setSince={setSince} />
      <div className="grid grid-cols-[repeat(auto-fit,minmax(11rem,1fr))] gap-3">
        <StatTile icon={ActivityIcon} label={t("posture.tls.sessions")} value={fmtInt(sessions)} />
        <StatTile icon={PercentIcon} label={t("posture.tls.successRate")} value={fmtPct(tls.success, sessions)} />
        <StatTile icon={TriangleAlertIcon} label={t("posture.tls.failures")} value={fmtInt(tls.failure)} tone={tls.failure ? "text-tone-red" : undefined} />
        <StatTile icon={FileTextIcon} label={t("posture.tls.reports")} value={fmtInt(tls.reports)} />
      </div>
      <div className="grid gap-4 xl:grid-cols-3">
        <FailureTypes tls={tls} />
        <Section title={t("posture.tls.failuresTable")} icon={MailXIcon} count={tls.failures.length} className="xl:col-span-2">
          {tls.failures.length ? (
            <TlsFailuresTable failures={tls.failures} />
          ) : (
            <span className="text-sm text-muted-foreground">{t("posture.tls.noFailures")}</span>
          )}
        </Section>
      </div>
      <Section title={t("posture.tls.list")} icon={FileTextIcon} count={tls.list.length}>
        <Table>
          <TableHeader>
            <tr>
              <TableHead className="w-full">{t("posture.dmarc.col.org")}</TableHead>
              <TableHead>{t("posture.dmarc.col.reportId")}</TableHead>
              <TableHead>{t("posture.dmarc.col.period")}</TableHead>
              <TableHead className="text-right">{t("posture.tls.col.success")}</TableHead>
              <TableHead className="text-right">{t("posture.tls.col.failure")}</TableHead>
            </tr>
          </TableHeader>
          <TableBody>
            {tls.list.map((r) => (
              <TableRow
                key={r.id}
                data-report={r.id}
                className={cn("cursor-pointer", report === r.id && "[&>td]:bg-active/[0.07]")}
                data-state={report === r.id ? "selected" : undefined}
                onClick={() => openReport(r.id)}
              >
                <TableCell className="max-w-0">
                  <span className="flex min-w-0 items-center gap-1.5">
                    {!r.authenticated && <UnauthBadge />}
                    <span className="truncate" title={r.org}>
                      {r.org}
                    </span>
                  </span>
                </TableCell>
                <TableCell className="max-w-48 truncate font-mono text-xs text-label" title={r.report_id}>
                  {r.report_id}
                </TableCell>
                <TableCell className="text-sm text-label">
                  <Period begin={r.begin} end={r.end} />
                </TableCell>
                <TableCell className="text-right tabular-nums">{fmtInt(r.success)}</TableCell>
                <TableCell className={cn("text-right tabular-nums", r.failure ? "text-tone-red" : "text-muted-foreground")}>
                  {fmtInt(r.failure)}
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </Section>
    </div>
  )
}
