import * as React from "react"
import { Link } from "react-router"
import { useTranslation } from "react-i18next"
import {
  ArrowRightIcon,
  CalendarDaysIcon,
  FileBadgeIcon,
  FileTextIcon,
  HistoryIcon,
  LightbulbIcon,
  ListChecksIcon,
  ServerIcon,
  WrenchIcon,
} from "lucide-react"

import type { PostureCert, PostureCheck, PostureDomain, PostureRecord, PostureReport, PostureWindow } from "@/api/client"
import { usePostureReport, usePostureReports } from "@/api/hooks"
import { Chip } from "@/components/badges"
import { CopyButton } from "@/components/copy-button"
import { Facts, listClass, RawLines, Section, StatusBadge, UnauthBadge } from "@/components/posture-bits"
import { EmptyState, ErrorState, LoadingBlock } from "@/components/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { fmtDate, fmtDateTime, fmtInt, fmtPct, fmtRelative } from "@/lib/format"
import { checkKey, checkLabel, FAMILY_ICON, familyLabel, postureText, statusFill } from "@/lib/posture"
import { cn } from "@/lib/utils"

type Change = PostureDomain["changes"][number]

function Period({ begin, end }: { begin?: string; end?: string }) {
  if (!begin && !end) return <>-</>
  const opts: Intl.DateTimeFormatOptions = { month: "short", day: "numeric" }
  return (
    <span className="whitespace-nowrap" title={`${fmtDateTime(begin)} - ${fmtDateTime(end)}`}>
      {begin ? fmtDate(begin, opts) : "?"} - {end ? fmtDate(end, opts) : "?"}
    </span>
  )
}

function FixRecord({ fix }: { fix: NonNullable<PostureCheck["fix"]> }) {
  const { t } = useTranslation()
  return (
    <div className="flex flex-col gap-1 rounded-md border bg-row px-3 py-2" data-testid="posture-fix">
      <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
        <WrenchIcon className="size-3.5" /> {t("posture.panel.fix")}
      </div>
      <div className="grid grid-cols-[auto_1fr_auto] items-start gap-x-3 gap-y-1 font-mono text-xs">
        <span className="text-muted-foreground">{t("posture.panel.name")}</span>
        <span className="break-all">{fix.name}</span>
        <CopyButton value={fix.name} label={t("posture.panel.copy")} />
        <span className="text-muted-foreground">{t("posture.panel.type")}</span>
        <span className="col-span-2">{fix.type}</span>
        <span className="text-muted-foreground">{t("posture.panel.value")}</span>
        <span className="break-all">{fix.value}</span>
        <CopyButton value={fix.value} label={t("posture.panel.copy")} />
      </div>
    </div>
  )
}

function CertFacts({ cert }: { cert: PostureCert }) {
  const { t } = useTranslation()
  const mono = (s: string) => <span className="font-mono text-xs break-all">{s}</span>
  const rows: [string, React.ReactNode][] = [
    [t("posture.cert.subject"), mono(cert.subject)],
    [t("posture.cert.issuer"), mono(cert.issuer)],
  ]
  if (cert.sans?.length) rows.push([t("posture.cert.sans"), mono(cert.sans.join(", "))])
  rows.push(
    [t("posture.cert.validity"), t("posture.cert.validRange", { from: fmtDateTime(cert.not_before), to: fmtDateTime(cert.not_after) })],
    [
      t("posture.cert.daysLeft"),
      <span key="d" className={cn("tabular-nums", cert.days_left < 0 ? "text-tone-red" : cert.days_left < 21 && "text-tone-amber")}>
        {fmtInt(cert.days_left)}
      </span>,
    ]
  )
  if (cert.tls_version) rows.push([t("posture.cert.tls"), cert.tls_version])
  if (cert.cipher) rows.push([t("posture.cert.cipher"), mono(cert.cipher)])
  rows.push(
    [t("posture.cert.key"), t("posture.cert.keyBits", { type: cert.key_type, bits: cert.key_bits ? String(cert.key_bits) : "" }).trim()],
    [t("posture.cert.sigAlg"), cert.sig_alg],
    [
      t("posture.cert.chain"),
      cert.chain_valid ? (
        <span key="c" className="text-tone-green">{t("posture.cert.chainOk")}</span>
      ) : (
        <span key="c" className="text-tone-red">
          {t("posture.cert.chainBad")}
          {cert.chain_error ? `: ${cert.chain_error}` : ""}
        </span>
      ),
    ],
    [t("posture.cert.nameMatch"), cert.name_match ? t("common.yes") : <span key="n" className="text-tone-red">{t("common.no")}</span>],
    [t("posture.cert.sha256"), mono(cert.sha256)]
  )
  return (
    <div className="flex flex-col gap-1.5 rounded-md border bg-row px-3 py-2" data-testid="posture-cert">
      <div className="flex items-center gap-1.5 text-xs font-medium text-muted-foreground">
        <FileBadgeIcon className="size-3.5" /> {t("posture.cert.title")}
      </div>
      <Facts rows={rows} className="text-xs" />
    </div>
  )
}

/** One sub-check with everything the server knows about it. */
function CheckItem({ c, focused }: { c: PostureCheck; focused?: boolean }) {
  const { t } = useTranslation()
  return (
    <li className={cn("flex flex-col gap-2 px-3 py-2.5", focused && "bg-active/[0.07]")} data-check={checkKey(c)}>
      <div className="flex min-w-0 items-center gap-2">
        <StatusBadge value={c.status} />
        <span className="shrink-0 text-sm font-medium">{checkLabel(c.name)}</span>
        <span className="ml-auto min-w-0 truncate font-mono text-xs text-muted-foreground" title={c.target}>
          {c.target}
        </span>
      </div>
      <div className="text-sm break-words">{postureText("result", c.code, c.params)}</div>
      {c.records && c.records.length > 0 && (
        <div className="flex flex-col gap-1">
          <span className="text-xs text-muted-foreground">{t("posture.panel.records")}</span>
          <RawLines lines={c.records} />
        </div>
      )}
      {c.hint && (
        <div className="flex items-start gap-2 text-sm text-label">
          <LightbulbIcon className="mt-0.5 size-4 shrink-0 text-tone-amber" aria-label={t("posture.panel.hint")} />
          <span className="min-w-0 break-words">{postureText("hint", c.hint, { ...c.params, ...c.hint_params })}</span>
        </div>
      )}
      {c.fix && <FixRecord fix={c.fix} />}
      {c.cert && <CertFacts cert={c.cert} />}
      <div className="text-xs text-muted-foreground">
        <span title={fmtDateTime(c.since)}>
          {t("posture.col.since")} {fmtRelative(c.since)}
        </span>
        {" · "}
        <span title={fmtDateTime(c.checked_at)}>
          {t("posture.col.checked")} {fmtRelative(c.checked_at)}
        </span>
      </div>
    </li>
  )
}

function splitKey(key: string): { family: string; name: string; target: string } {
  const [family = "", name = "", ...rest] = key.split("/")
  return { family, name, target: rest.join("/") }
}

function History({ changes }: { changes: Change[] }) {
  const { t } = useTranslation()
  return (
    <Section title={t("posture.panel.history")} icon={HistoryIcon} count={changes.length}>
      {changes.length ? (
        <ul className={listClass}>
          {changes.map((ch, i) => {
            const k = splitKey(ch.key)
            return (
              <li key={`${ch.at}-${ch.key}-${i}`} className="flex min-w-0 flex-wrap items-center gap-2 px-3 py-1.5 text-sm">
                <span className="w-28 shrink-0 text-xs text-muted-foreground tabular-nums" title={fmtDateTime(ch.at)}>
                  {fmtRelative(ch.at)}
                </span>
                <span className="shrink-0 font-medium">
                  {familyLabel(k.family)} · {checkLabel(k.name)}
                </span>
                <span className="flex shrink-0 items-center gap-1">
                  {ch.from ? <StatusBadge value={ch.from} /> : <Chip tone="blue">{t("posture.panel.added")}</Chip>}
                  <ArrowRightIcon className="size-3 text-muted-foreground" />
                  {ch.to ? <StatusBadge value={ch.to} /> : <Chip tone="gray">{t("posture.panel.removed")}</Chip>}
                </span>
                <span className="min-w-0 flex-1 truncate font-mono text-xs text-muted-foreground" title={k.target}>
                  {k.target}
                </span>
              </li>
            )
          })}
        </ul>
      ) : (
        <span className="text-sm text-muted-foreground">{t("posture.panel.noChanges")}</span>
      )}
    </Section>
  )
}

function isoDay(d: Date): string {
  return d.toISOString().slice(0, 10)
}

/** The worst status per day for the last 30 days, oldest on the left. */
export function Timeline({ days }: { days: PostureDomain["timeline"] }) {
  const { t } = useTranslation()
  const by = new Map(days.map((d) => [d.day, d]))
  const [now] = React.useState(() => Date.now())
  const cells = Array.from({ length: 30 }, (_, i) => isoDay(new Date(now - (29 - i) * 86_400_000)))
  return (
    <Section title={t("posture.panel.timeline")} icon={CalendarDaysIcon}>
      <div className="flex h-7 gap-0.5" data-testid="posture-timeline">
        {cells.map((day) => {
          const d = by.get(day)
          const label = fmtDate(day, { month: "short", day: "numeric", timeZone: "UTC" })
          const title = d
            ? t("posture.panel.runs", { day: label, status: t(`posture.status.${d.status}`), runs: fmtInt(d.runs) })
            : t("posture.panel.noRuns", { day: label })
          return <span key={day} title={title} className={cn("min-w-1 flex-1 rounded-sm", d ? statusFill(d.status) : "bg-head")} />
        })}
      </div>
    </Section>
  )
}

/** The family's sub-checks, its status history and the domain's timeline. */
export function FamilyPanel({ detail, family }: { detail: PostureDomain; family: string }) {
  const { t } = useTranslation()
  const checks = detail.checks.filter((c) => c.family === family)
  const changes = detail.changes.filter((c) => c.family === family)
  const tile = detail.families.find((f) => f.family === family)
  const Icon = FAMILY_ICON[family as keyof typeof FAMILY_ICON] ?? ListChecksIcon
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-2">
        <Icon className="size-5 text-brand" />
        <h2 className="text-lg font-medium">{familyLabel(family)}</h2>
        {tile && <StatusBadge value={tile.status} />}
        {tile && (
          <span className="text-xs text-muted-foreground" title={fmtDateTime(tile.since)}>
            {t("posture.col.since")} {fmtRelative(tile.since)}
          </span>
        )}
      </div>
      <Section title={t("posture.panel.checks")} icon={ListChecksIcon} count={checks.length}>
        {checks.length ? (
          <ul className={listClass}>
            {checks.map((c) => (
              <CheckItem key={checkKey(c)} c={c} />
            ))}
          </ul>
        ) : (
          <span className="text-sm text-muted-foreground">{t("posture.noChecks")}</span>
        )}
      </Section>
      <History changes={changes} />
      <Timeline days={detail.timeline} />
    </div>
  )
}

/** One check, opened from the table, with its own history. */
export function CheckPanel({ detail, checkId }: { detail: PostureDomain; checkId: string }) {
  const { t } = useTranslation()
  const c = detail.checks.find((x) => checkKey(x) === checkId)
  const changes = detail.changes.filter((x) => x.key === checkId)
  const k = splitKey(checkId)
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-lg font-medium">
          {familyLabel(k.family)} · {checkLabel(k.name)}
        </h2>
      </div>
      {c ? (
        <ul className={listClass}>
          <CheckItem c={c} focused />
        </ul>
      ) : (
        <EmptyState title={t("posture.noCheck")} />
      )}
      <History changes={changes} />
    </div>
  )
}

function Aligned({ v }: { v: string }) {
  return <span className={cn(v === "pass" ? "text-tone-green" : v === "fail" ? "text-tone-red" : "text-muted-foreground")}>{v || "-"}</span>
}

/** Per-record rows of DMARC reports. Everything here was written by the reporter. */
function RecordsTable({ records, withReporter }: { records: PostureRecord[]; withReporter?: boolean }) {
  const { t } = useTranslation()
  return (
    <Table>
      <TableHeader>
        <tr>
          {withReporter && <TableHead>{t("posture.dmarc.col.org")}</TableHead>}
          {!withReporter && <TableHead>{t("posture.dmarc.col.ip")}</TableHead>}
          <TableHead className="text-right">{t("posture.dmarc.col.count")}</TableHead>
          <TableHead>{t("posture.dmarc.col.disposition")}</TableHead>
          <TableHead>{t("posture.dmarc.col.result")}</TableHead>
          <TableHead>{t("posture.dmarc.col.from")}</TableHead>
        </tr>
      </TableHeader>
      <TableBody>
        {records.map((r, i) => (
          <TableRow key={`${r.report_key ?? ""}-${r.source_ip}-${i}`}>
            {withReporter && (
              <TableCell className="max-w-0 min-w-40">
                <div className="flex min-w-0 items-center gap-1.5">
                  <span className="truncate text-sm" title={r.org}>
                    {r.org}
                  </span>
                  {!r.authenticated && <UnauthBadge />}
                </div>
                <div className="truncate font-mono text-[11px] text-muted-foreground" title={r.report_id}>
                  {r.report_id}
                </div>
                <div className="text-[11px] text-muted-foreground">
                  <Period begin={r.begin} end={r.end} />
                </div>
              </TableCell>
            )}
            {!withReporter && <TableCell className="font-mono text-xs">{r.source_ip}</TableCell>}
            <TableCell className="text-right tabular-nums">{fmtInt(r.count)}</TableCell>
            <TableCell className="font-mono text-xs">{r.disposition || "-"}</TableCell>
            <TableCell className="font-mono text-xs whitespace-nowrap">
              <Aligned v={r.dkim_aligned} /> / <Aligned v={r.spf_aligned} />
              <div className="max-w-48 truncate text-[11px] text-muted-foreground" title={`${r.dkim_domains} ${r.spf_domain}`}>
                {[r.dkim_result && `dkim=${r.dkim_result}`, r.spf_result && `spf=${r.spf_result}`].filter(Boolean).join(" ")}
              </div>
            </TableCell>
            <TableCell className="max-w-0 min-w-32 font-mono text-xs">
              <div className="truncate" title={r.header_from}>
                {r.header_from || "-"}
              </div>
              {r.envelope_from && (
                <div className="truncate text-[11px] text-muted-foreground" title={r.envelope_from}>
                  {r.envelope_from}
                </div>
              )}
              {r.reason && (
                <div className="truncate text-[11px] text-muted-foreground" title={r.reason}>
                  {r.reason}
                </div>
              )}
            </TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}

/** One sending source of the DMARC reports and its per-reporter records. */
export function SourcePanel({ domain, since, ip }: { domain: string; since: PostureWindow; ip: string }) {
  const { t } = useTranslation()
  const q = usePostureReports(domain, since, ip)
  if (q.isPending) return <LoadingBlock />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const s = q.data.dmarc.sources.find((x) => x.ip === ip)
  const records = q.data.dmarc.source_records ?? []
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-2">
        <ServerIcon className="size-5 text-brand" />
        <h2 className="font-mono text-lg font-medium">{ip}</h2>
        {s?.ours && (
          <Chip tone="green" title={t("posture.dmarc.oursTitle")}>
            {t("posture.dmarc.ours")}
          </Chip>
        )}
      </div>
      {s && (
        <Facts
          rows={[
            [t("posture.dmarc.col.ptr"), <span key="p" className="font-mono text-xs break-all">{s.ptr || "-"}</span>],
            [t("posture.dmarc.col.messages"), fmtInt(s.messages)],
            [t("posture.dmarc.col.pass"), `${fmtInt(s.pass)} (${fmtPct(s.pass, s.messages)})`],
            [t("posture.dmarc.col.fail"), <span key="f" className={cn(s.fail > 0 && "text-tone-red")}>{fmtInt(s.fail)}</span>],
            [t("posture.dmarc.col.dkim"), fmtInt(s.dkim_pass)],
            [t("posture.dmarc.col.spf"), fmtInt(s.spf_pass)],
            [t("posture.dmarc.col.reporters"), fmtInt(s.reporters)],
            [t("posture.dmarc.col.disposition"), <span key="d" className="font-mono text-xs">{s.disposition || "-"}</span>],
          ]}
        />
      )}
      <Section title={t("posture.dmarc.records")} icon={FileTextIcon} count={records.length}>
        {records.length ? (
          <RecordsTable records={records} withReporter />
        ) : (
          <span className="text-sm text-muted-foreground">{t("posture.dmarc.noRecords")}</span>
        )}
      </Section>
    </div>
  )
}

/** One DMARC or TLS report as received. */
export function ReportPanel({ domain, id }: { domain: string; id: string }) {
  const { t } = useTranslation()
  const q = usePostureReport(domain, id)
  if (q.isPending) return <LoadingBlock />
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const r = q.data
  const meta = r.dmarc ?? r.tls
  if (!meta) return <EmptyState title={t("states.notFound")} />
  const rows: [string, React.ReactNode][] = [
    [t("posture.report.reporter"), meta.org],
    [t("posture.report.reportId"), <span key="i" className="font-mono text-xs break-all">{meta.report_id}</span>],
    [t("posture.report.period"), <Period key="p" begin={meta.begin} end={meta.end} />],
    [t("posture.report.mailFrom"), <span key="m" className="font-mono text-xs break-all">{meta.mail_from || "-"}</span>],
    [t("posture.report.dmarcResult"), <span key="r" className="font-mono text-xs">{meta.dmarc_result || "-"}</span>],
  ]
  if (meta.message_id) {
    rows.push([
      t("posture.report.message"),
      <Link key="l" to={`/messages?id=${encodeURIComponent(meta.message_id)}`} className="font-mono text-xs text-active hover:underline">
        {meta.message_id}
      </Link>,
    ])
  }
  if (r.dmarc?.policy) rows.push([t("posture.report.policy"), <span key="o" className="font-mono text-xs break-all">{r.dmarc.policy}</span>])
  if (r.email) rows.push([t("posture.report.email"), <span key="e" className="font-mono text-xs break-all">{r.email}</span>])
  if (r.contact) rows.push([t("posture.report.contact"), <span key="c" className="font-mono text-xs break-all">{r.contact}</span>])
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-wrap items-center gap-2">
        <FileTextIcon className="size-5 text-brand" />
        <h2 className="text-lg font-medium">{r.kind === "tls" ? t("posture.report.tls") : t("posture.report.dmarc")}</h2>
        {!meta.authenticated && <UnauthBadge />}
        {meta.truncated && <Chip tone="gray">{t("posture.dmarc.truncated")}</Chip>}
      </div>
      <Facts rows={rows} />
      {r.kind === "dmarc" && (
        <Section title={t("posture.report.records")} icon={ListChecksIcon} count={r.records?.length ?? 0}>
          <RecordsTable records={r.records ?? []} />
        </Section>
      )}
      {r.kind === "tls" && (
        <>
          <Section title={t("posture.report.policies")} icon={FileBadgeIcon} count={r.policies?.length ?? 0}>
            <Table>
              <TableHeader>
                <tr>
                  <TableHead>{t("posture.tls.col.policy")}</TableHead>
                  <TableHead>{t("posture.tls.col.domain")}</TableHead>
                  <TableHead>{t("posture.tls.col.mxHosts")}</TableHead>
                  <TableHead className="text-right">{t("posture.tls.col.success")}</TableHead>
                  <TableHead className="text-right">{t("posture.tls.col.failure")}</TableHead>
                </tr>
              </TableHeader>
              <TableBody>
                {(r.policies ?? []).map((p, i) => (
                  <TableRow key={`${p.type}-${p.domain}-${i}`}>
                    <TableCell className="font-mono text-xs">{p.type}</TableCell>
                    <TableCell className="font-mono text-xs break-all">{p.domain}</TableCell>
                    <TableCell className="max-w-0 min-w-32 truncate font-mono text-xs" title={p.mx_hosts}>
                      {p.mx_hosts || "-"}
                    </TableCell>
                    <TableCell className="text-right tabular-nums">{fmtInt(p.success)}</TableCell>
                    <TableCell className={cn("text-right tabular-nums", p.failure > 0 && "text-tone-red")}>{fmtInt(p.failure)}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          </Section>
          <Section title={t("posture.report.failures")} icon={FileTextIcon} count={r.failures?.length ?? 0}>
            {r.failures?.length ? (
              <TlsFailuresTable failures={r.failures} />
            ) : (
              <span className="text-sm text-muted-foreground">{t("posture.tls.noFailures")}</span>
            )}
          </Section>
        </>
      )}
    </div>
  )
}

export function TlsFailuresTable({ failures }: { failures: NonNullable<PostureReport["failures"]> }) {
  const { t } = useTranslation()
  return (
    <Table>
      <TableHeader>
        <tr>
          <TableHead>{t("posture.tls.col.type")}</TableHead>
          <TableHead>{t("posture.tls.col.mx")}</TableHead>
          <TableHead>{t("posture.tls.col.sending")}</TableHead>
          <TableHead>{t("posture.tls.col.receiving")}</TableHead>
          <TableHead className="text-right">{t("posture.tls.col.count")}</TableHead>
        </tr>
      </TableHeader>
      <TableBody>
        {failures.map((f, i) => (
          <TableRow key={`${f.result_type}-${f.receiving_mx}-${f.sending_ip}-${i}`}>
            <TableCell className="font-mono text-xs text-tone-red">{f.result_type}</TableCell>
            <TableCell className="max-w-0 min-w-32 truncate font-mono text-xs" title={f.receiving_mx}>
              {f.receiving_mx || "-"}
            </TableCell>
            <TableCell className="font-mono text-xs">{f.sending_ip || "-"}</TableCell>
            <TableCell className="font-mono text-xs">{f.receiving_ip || "-"}</TableCell>
            <TableCell className="text-right tabular-nums">{fmtInt(f.count)}</TableCell>
          </TableRow>
        ))}
      </TableBody>
    </Table>
  )
}
