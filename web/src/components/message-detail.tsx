import * as React from "react"
import {
  ActivityIcon,
  AlertTriangleIcon,
  CheckCircle2Icon,
  ChevronRightIcon,
  CircleSlashIcon,
  FileTextIcon,
  GaugeIcon,
  HighlighterIcon,
  LanguagesIcon,
  NetworkIcon,
  PaperclipIcon,
  ScrollTextIcon,
  ShieldAlertIcon,
  UserRoundIcon,
  XCircleIcon,
} from "lucide-react"
import type { TFunction } from "i18next"
import { useTranslation } from "react-i18next"

import type { Artifact, Finding, MessageDetail, PluginRun, PolicyView, Severity } from "@/api/client"
import { SEVERITIES } from "@/api/client"
import { Chip, DirectionBadge, DispositionBadge, SeverityBadge, StateBadge } from "@/components/badges"
import { CopyButton } from "@/components/copy-button"
import { DefangedDomain, DefangedText, DefangedUrl } from "@/components/defanged"
import { EmptyState } from "@/components/states"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { rich, slot } from "@/i18n/rich"
import { containsUrl, defangText } from "@/lib/defang"
import { domainOf, fmtBytes, fmtDateTime, fmtMs, fmtUsd, parseAddress } from "@/lib/format"
import { defangChars, findOccurrences, segment, type Needle, type Occurrence } from "@/lib/highlight"
import { DISP_TONE, SEV_TONE, TONE_FILL, TONE_TEXT, type Tone } from "@/lib/tones"
import { cn } from "@/lib/utils"

// SECURITY: every string of a MessageDetail except the gateway's own enums
// and numbers comes from the message and is attacker-controlled. It is only
// ever rendered as a React text child (escaped), never as markup, never as
// an href or src. URLs are defanged. Keep it that way: no raw-HTML props,
// no <a href={...}> with message data (a test checks both). Highlights cut
// the text into plain string pieces; they never build markup.

type Thresholds = PolicyView["thresholds"]

function sevRank(s: Severity): number {
  return SEVERITIES.indexOf(s)
}

// ---- highlight state shared by findings, headers and body ---------------------

interface Highlight {
  findings: Map<string, Finding>
  active: string | null
  setActive: (key: string | null) => void
  selected: string | null
  select: (key: string) => void
}

const HighlightContext = React.createContext<Highlight | null>(null)

function useHighlight(): Highlight {
  const ctx = React.useContext(HighlightContext)
  if (!ctx) throw new Error("useHighlight outside MessageDetailView")
  return ctx
}

const findingDomId = (key: string) => `finding-${key}`

const MARK_TONE: Record<Tone, string> = {
  red: "bg-tone-red-bg decoration-tone-red",
  orange: "bg-tone-orange-bg decoration-tone-orange",
  amber: "bg-tone-amber-bg decoration-tone-amber",
  green: "bg-tone-green-bg decoration-tone-green",
  blue: "bg-tone-blue-bg decoration-tone-blue",
  purple: "bg-tone-purple-bg decoration-tone-purple",
  gray: "bg-tone-gray-bg decoration-tone-gray",
}

const RING_TONE: Record<Tone, string> = {
  red: "ring-tone-red",
  orange: "ring-tone-orange",
  amber: "ring-tone-amber",
  green: "ring-tone-green",
  blue: "ring-tone-blue",
  purple: "ring-tone-purple",
  gray: "ring-tone-gray",
}

function topFinding(keys: string[], findings: Map<string, Finding>): Finding | undefined {
  let best: Finding | undefined
  for (const k of keys) {
    const f = findings.get(k)
    if (f && (!best || sevRank(f.severity) > sevRank(best.severity))) best = f
  }
  return best
}

function FindingsTip({ keys }: { keys: string[] }) {
  const { t } = useTranslation()
  const { findings } = useHighlight()
  return (
    <div className="flex flex-col gap-2">
      {keys.map((k) => {
        const f = findings.get(k)
        if (!f) return null
        return (
          <div key={k} className="flex flex-col gap-0.5">
            <div className="flex items-center gap-2">
              <span className={cn("font-mono font-semibold", TONE_TEXT[SEV_TONE[f.severity]])}>{f.rule_id}</span>
              <span className="opacity-80">{t(`severity.${f.severity}`, { defaultValue: f.severity })}</span>
              <span className="font-mono tabular-nums">+{f.score}</span>
            </div>
            <span className="break-words opacity-90">{f.title}</span>
          </div>
        )
      })}
      <span className="text-[11px] opacity-60">{t("message.clickFinding")}</span>
    </div>
  )
}

/** One highlighted piece of text: a <mark> holding a plain string. */
function Mark({ keys, children }: { keys: string[]; children: string }) {
  const { findings, active, setActive, select } = useHighlight()
  const f = topFinding(keys, findings)
  const tone = f ? SEV_TONE[f.severity] : "gray"
  const on = active !== null && keys.includes(active)
  return (
    <Tooltip>
      <TooltipTrigger
        render={
          // A <mark> and not a <button>: a button cannot wrap across lines
          // inside the body text. The text inside it is its label.
          // oxlint-disable-next-line jsx-a11y/control-has-associated-label
          <mark
            // oxlint-disable-next-line jsx-a11y/no-noninteractive-element-to-interactive-role, jsx-a11y/prefer-tag-over-role
            role="button"
            tabIndex={0}
            data-finding={keys.join(" ")}
            data-active={on || undefined}
            className={cn(
              "cursor-pointer rounded-[3px] text-inherit underline decoration-2 underline-offset-2 outline-none focus-visible:ring-2",
              MARK_TONE[tone],
              RING_TONE[tone],
              on && "ring-2"
            )}
            onMouseEnter={() => setActive(keys[0])}
            onMouseLeave={() => setActive(null)}
            onFocus={() => setActive(keys[0])}
            onBlur={() => setActive(null)}
            onClick={() => select(keys[0])}
            onKeyDown={(e) => {
              if (e.key === "Enter" || e.key === " ") {
                e.preventDefault()
                e.stopPropagation()
                select(keys[0])
              }
            }}
          />
        }
      >
        {children}
      </TooltipTrigger>
      <TooltipContent side="top" className="max-w-xs">
        <FindingsTip keys={keys} />
      </TooltipContent>
    </Tooltip>
  )
}

/** Text with finding occurrences marked; URLs shown defanged, matched on the original. */
function HighlightedText({ text, occ }: { text: string; occ: Occurrence[] }) {
  const chars = React.useMemo(() => defangChars(text), [text])
  const segs = React.useMemo(() => segment(text, occ), [text, occ])
  return (
    <>
      {segs.map((s) => {
        const display = chars.slice(s.start, s.end).join("")
        return s.keys.length ? (
          <Mark key={s.start} keys={s.keys}>
            {display}
          </Mark>
        ) : (
          <React.Fragment key={s.start}>{display}</React.Fragment>
        )
      })}
    </>
  )
}

/** Needles (artifact values) per finding, and the header names findings point at. */
function useFindingTargets(m: MessageDetail) {
  return React.useMemo(() => {
    const byId = new Map(m.artifacts.map((a) => [a.id, a]))
    const needles: Needle[] = []
    const headerKeys = new Map<string, string[]>()
    m.findings.forEach((f, i) => {
      const key = String(i)
      for (const id of f.artifact_ids ?? []) {
        const a = byId.get(id)
        if (!a) continue
        needles.push({ key, text: a.value })
        if (a.normalized && a.normalized !== a.value) needles.push({ key, text: a.normalized })
        const loc = /^header\.(.+)$/i.exec(a.location ?? "")
        if (loc) {
          const name = loc[1].toLowerCase()
          headerKeys.set(name, [...new Set([...(headerKeys.get(name) ?? []), key])])
        }
      }
    })
    return { needles, headerKeys }
  }, [m.artifacts, m.findings])
}

// ---- small building blocks -----------------------------------------------------

function Label({ children }: { children: React.ReactNode }) {
  return <div className="mb-1 text-[11px] font-medium tracking-wide text-muted-foreground uppercase">{children}</div>
}

function KV({ k, children, mono }: { k: string; children: React.ReactNode; mono?: boolean }) {
  return (
    <div className="flex items-start justify-between gap-4 py-1.5">
      <dt className="shrink-0 text-muted-foreground">{k}</dt>
      <dd className={cn("min-w-0 text-right break-words", mono && "font-mono text-xs leading-5")}>{children}</dd>
    </div>
  )
}

/** A secondary section, collapsed by default; its content stays in the DOM while hidden. */
function Collapsible({
  title,
  icon: Icon,
  summary,
  children,
  defaultOpen = false,
}: {
  title: string
  icon: React.ComponentType<{ className?: string }>
  summary?: React.ReactNode
  children: React.ReactNode
  defaultOpen?: boolean
}) {
  const [open, setOpen] = React.useState(defaultOpen)
  const id = React.useId()
  return (
    <Card>
      <button
        type="button"
        aria-expanded={open}
        aria-controls={id}
        onClick={() => setOpen(!open)}
        className="flex min-h-12 w-full flex-wrap items-center gap-x-2 gap-y-1 rounded-lg px-4 py-2.5 text-left outline-none hover:bg-row-hover focus-visible:ring-2 focus-visible:ring-ring"
      >
        <ChevronRightIcon className={cn("size-4 text-muted-foreground transition-transform", open && "rotate-90")} />
        <Icon className="size-5 text-brand" />
        <span className="text-[15px] font-medium text-subtle">{title}</span>
        {summary && <span className="ml-auto text-xs text-muted-foreground">{summary}</span>}
      </button>
      <div id={id} hidden={!open} className="px-4 pb-4">
        {children}
      </div>
    </Card>
  )
}

function header(m: MessageDetail, name: string): string | undefined {
  const lower = name.toLowerCase()
  return m.headers.find((h) => h.name.toLowerCase() === lower)?.value
}

// ---- verdict --------------------------------------------------------------------

export function ScoreCard({ m, thresholds }: { m: MessageDetail; thresholds?: Thresholds }) {
  const { t } = useTranslation()
  const tag = thresholds?.tag
  const quar = thresholds?.quarantine
  const rej = thresholds?.reject
  const known = tag !== undefined && quar !== undefined && rej !== undefined
  const max = Math.max(known ? rej * 1.25 : 25, m.score + 2)
  const pct = (v: number) => `${Math.min(100, Math.max(0, (v / max) * 100))}%`
  const tone = DISP_TONE[m.disposition] ?? "gray"
  // One strip: score and verdict, the threshold bar, the findings summary.
  // Widths and positions go through React's style prop (CSSOM), which the
  // Content-Security-Policy allows; style="" attributes in HTML would not be.
  return (
    <section
      aria-label={t("message.verdict")}
      className="flex flex-wrap items-center gap-x-5 gap-y-3 rounded-lg border bg-card px-4 py-3"
    >
      <div className="flex min-w-0 items-center gap-3">
        <GaugeIcon className="size-5 shrink-0 text-brand" aria-hidden />
        <div className="flex items-baseline gap-1">
          <span className={cn("text-3xl leading-none font-normal tabular-nums", TONE_TEXT[tone])}>{m.score}</span>
          <span className="text-xs text-muted-foreground">{t("message.score")}</span>
        </div>
        <div className="flex min-w-0 flex-col gap-1">
          <div className="flex items-center gap-1.5">
            <DispositionBadge value={m.disposition} />
            <StateBadge value={m.state} />
          </div>
          {m.reason && <span className="font-mono text-[11px] break-words text-muted-foreground">{m.reason}</span>}
        </div>
      </div>
      {known ? (
        <div
          className="flex min-w-52 flex-1 flex-col gap-1 pt-1"
          title={t("message.thresholds", { tag, quarantine: quar, reject: rej })}
        >
          <div className="relative h-2 w-full rounded-full bg-muted" aria-hidden>
            <div className="absolute inset-y-0 left-0 rounded-l-full bg-disp-accept/60" style={{ width: pct(tag) }} />
            <div
              className="absolute inset-y-0 bg-disp-tag/60"
              style={{ left: pct(tag), width: `calc(${pct(quar)} - ${pct(tag)})` }}
            />
            <div
              className="absolute inset-y-0 bg-disp-quarantine/60"
              style={{ left: pct(quar), width: `calc(${pct(rej)} - ${pct(quar)})` }}
            />
            <div className="absolute inset-y-0 right-0 rounded-r-full bg-disp-reject/60" style={{ left: pct(rej) }} />
            <div
              className="absolute -inset-y-1 w-1 -translate-x-1/2 rounded bg-foreground ring-2 ring-background"
              style={{ left: pct(m.score) }}
            />
          </div>
          <div className="relative h-3.5 font-mono text-[10px] whitespace-nowrap text-muted-foreground">
            <span className="absolute -translate-x-1/2" style={{ left: pct(tag) }}>
              {tag}
            </span>
            <span className="absolute -translate-x-1/2" style={{ left: pct(quar) }}>
              {quar}
            </span>
            <span className="absolute -translate-x-1/2" style={{ left: pct(rej) }}>
              {rej}
            </span>
          </div>
        </div>
      ) : (
        <span className="flex-1 text-sm text-muted-foreground">{t("message.noThresholds")}</span>
      )}
      <div className="flex items-center gap-3 text-sm whitespace-nowrap">
        <span className="text-muted-foreground">
          {rich(t("message.findingsCount", { count: m.findings_count, n: slot("n") }), {
            n: <span className="font-medium text-foreground tabular-nums">{m.findings_count}</span>,
          })}
        </span>
        {m.top_severity && (
          <span className="flex items-center gap-1.5 text-muted-foreground">
            {rich(t("message.top", { severity: slot("severity") }), {
              severity: <SeverityBadge value={m.top_severity} />,
            })}
          </span>
        )}
      </div>
    </section>
  )
}

export function SenderCard({ m, action }: { m: MessageDetail; action?: React.ReactNode }) {
  const { t } = useTranslation()
  const shown = parseAddress(m.header_from ?? header(m, "From"))
  const envelope = m.envelope.mail_from ?? m.mail_from
  const replyTo = header(m, "Reply-To")
  const warnings: string[] = []
  const shownDomain = domainOf(shown.address)
  const envDomain = domainOf(envelope ?? "")
  if (shownDomain && envDomain && shownDomain !== envDomain) {
    warnings.push(t("message.warnDomain", { shown: shownDomain, envelope: envDomain }))
  }
  const nameAddr = /[^\s<>"]+@[^\s<>"]+/.exec(shown.name)?.[0]
  if (nameAddr && nameAddr.toLowerCase() !== shown.address.toLowerCase()) {
    warnings.push(t("message.warnNameAddress", { address: nameAddr }))
  }
  if (replyTo) {
    const r = parseAddress(replyTo)
    if (r.address && domainOf(r.address) !== shownDomain) {
      warnings.push(t("message.warnReplyTo", { domain: domainOf(r.address) }))
    }
  }
  const auth = ["auth.spf", "auth.dkim", "auth.dmarc"]
    .map((k) => [k.slice(5), m.annotations[k]] as const)
    .filter(([, v]) => v)
  // The language badge: the guessed language, or the script when it is a
  // language no phrase pack covers.
  const uncovered = m.annotations["lang.covered"] === "false"
  const lang = m.annotations["lang.guess"] || (uncovered ? m.annotations["lang.script"] : "")
  // The envelope sender is only worth a line when it is not the From address.
  const envDiffers = (envelope ?? "").toLowerCase() !== shown.address.toLowerCase()

  return (
    <section aria-label={t("message.sender")} className="flex flex-col gap-2 rounded-lg border bg-card px-4 py-3 text-sm">
      <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1.5">
        <UserRoundIcon className="size-5 shrink-0 text-brand" aria-hidden />
        <span className="sr-only">{t("message.senderSeen")}</span>
        <span className="min-w-0 leading-snug font-medium break-words" data-testid="display-name">
          {shown.name || <span className="font-normal text-muted-foreground italic">{t("message.noDisplayName")}</span>}
        </span>
        <span
          className="min-w-0 font-mono text-xs break-all text-label"
          data-testid="from-address"
          title={envDiffers ? undefined : t("message.sameAsEnvelope")}
        >
          {shown.address || "-"}
        </span>
        {action}
        {(auth.length > 0 || lang) && (
          <span className="ml-auto flex flex-wrap gap-1.5">
            {lang && (
              <Chip
                tone={uncovered ? "amber" : "gray"}
                className="h-5 font-mono"
                title={t(uncovered ? "message.languageUncovered" : "message.language", { lang })}
              >
                <LanguagesIcon className="size-3" aria-hidden />
                <span data-testid="language">{lang}</span>
              </Chip>
            )}
            {auth.map(([k, v]) => (
              <Chip key={k} tone={v === "pass" ? "green" : v === "none" ? "gray" : "red"} className="h-5 font-mono">
                {k}={v}
              </Chip>
            ))}
          </span>
        )}
      </div>
      {(envDiffers || replyTo) && (
        <div className="flex flex-wrap gap-x-5 gap-y-1 pl-7.5 text-xs text-muted-foreground">
          {envDiffers && (
            <span className="min-w-0">
              {rich(t("message.envelopeSender", { address: slot("a") }), {
                a: (
                  <span className="font-mono break-all text-label" data-testid="envelope-sender">
                    {envelope || "<>"}
                  </span>
                ),
              })}
            </span>
          )}
          {replyTo && (
            <span className="min-w-0">
              {rich(t("message.replyTo", { address: slot("a") }), {
                a: <span className="font-mono break-all text-label">{replyTo}</span>,
              })}
            </span>
          )}
        </div>
      )}
      {warnings.length > 0 && (
        <ul className="ml-7.5 flex flex-col gap-1 rounded-md bg-tone-orange-bg px-2.5 py-1.5 text-xs text-tone-orange">
          {warnings.map((w) => (
            <li key={w} className="flex items-start gap-1.5">
              <AlertTriangleIcon className="mt-px size-3.5 shrink-0" />
              <span className="break-words">{w}</span>
            </li>
          ))}
        </ul>
      )}
    </section>
  )
}

// ---- findings (audit-log style) -----------------------------------------------

export function FindingsSection({
  m,
  counts,
  extra,
}: {
  m: MessageDetail
  counts: Map<string, number>
  extra?: (f: Finding) => React.ReactNode
}) {
  const { t } = useTranslation()
  const { active, setActive, selected, select } = useHighlight()
  const byId = React.useMemo(() => new Map(m.artifacts.map((a) => [a.id, a])), [m.artifacts])
  const groups = React.useMemo(() => {
    const g = new Map<string, { f: Finding; key: string }[]>()
    m.findings.forEach((f, i) => g.set(f.plugin, [...(g.get(f.plugin) ?? []), { f, key: String(i) }]))
    for (const list of g.values())
      list.sort((a, b) => sevRank(b.f.severity) - sevRank(a.f.severity) || b.f.score - a.f.score)
    // Plugins in pipeline order where known.
    const order = m.runs.map((r) => r.plugin)
    return [...g.entries()].sort(([a], [b]) => (order.indexOf(a) + 1 || 1e9) - (order.indexOf(b) + 1 || 1e9))
  }, [m.findings, m.runs])

  if (!m.findings.length) {
    return (
      <Card>
        <CardHeader title={t("message.findings")} icon={ShieldAlertIcon} count={0} />
        <CardContent>
          <EmptyState title={t("message.noFindings")} icon={CheckCircle2Icon} className="py-8">
            {t("message.noFindingsText")}
          </EmptyState>
        </CardContent>
      </Card>
    )
  }

  return (
    <Card>
      <CardHeader
        title={t("message.findings")}
        icon={ShieldAlertIcon}
        count={m.findings.length}
        action={
          <span className="hidden items-center gap-1.5 text-xs text-muted-foreground sm:inline-flex">
            <HighlighterIcon className="size-3.5" /> {t("message.marked")}
          </span>
        }
      />
      <CardContent className="flex flex-col gap-3" data-testid="findings">
        {groups.map(([plugin, list]) => {
          const total = list.reduce((s, x) => s + x.f.score, 0)
          return (
            <div key={plugin} className="overflow-hidden rounded-lg border">
              <div className="flex flex-wrap items-center gap-x-2 gap-y-1 border-b bg-head px-3 py-2 text-xs">
                <span className="font-mono font-semibold">{plugin}</span>
                <span className="text-muted-foreground">{t("message.pluginFindings", { count: list.length })}</span>
                <span className="ml-auto font-mono text-muted-foreground tabular-nums">
                  {t("message.scoreTotal", { total })}
                </span>
              </div>
              <ol className="divide-y bg-row">
                {list.map(({ f, key }) => {
                  const tone = SEV_TONE[f.severity]
                  const n = counts.get(key) ?? 0
                  return (
                    // Hover only adds emphasis; the "in text" button is the keyboard path.
                    // oxlint-disable-next-line jsx-a11y/no-noninteractive-element-interactions
                    <li
                      key={key}
                      id={findingDomId(key)}
                      tabIndex={-1}
                      onMouseEnter={() => setActive(key)}
                      onMouseLeave={() => setActive(null)}
                      className={cn(
                        "relative flex flex-col gap-1 py-2.5 pr-3 pl-4 text-sm outline-none transition-colors",
                        (active === key || selected === key) && "bg-row-hover",
                        selected === key && "ring-2 ring-active ring-inset"
                      )}
                    >
                      <span className={cn("absolute inset-y-0 left-0 w-1", TONE_FILL[tone])} aria-hidden />
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <SeverityBadge value={f.severity} />
                        <span className="font-mono text-[13px] font-semibold">{f.rule_id}</span>
                        <span className="font-mono text-xs text-muted-foreground tabular-nums">+{f.score}</span>
                        {f.action && f.action !== "none" && (
                          <Chip tone="red" className="font-mono">
                            action={f.action}
                          </Chip>
                        )}
                        {extra?.(f)}
                        {n > 0 && (
                          <button
                            type="button"
                            onClick={() => select(key)}
                            className="ml-auto inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs text-muted-foreground hover:bg-accent hover:text-foreground"
                            title={t("message.occurrences")}
                          >
                            <HighlighterIcon className="size-3.5" />
                            {t("message.inText", { count: n })}
                          </button>
                        )}
                      </div>
                      <div className="break-words">{f.title}</div>
                      {f.evidence && (
                        <div className="flex gap-2 font-mono text-xs">
                          <span className="shrink-0 text-muted-foreground">{t("message.evidence")}</span>
                          <DefangedText value={f.evidence} className="min-w-0" />
                        </div>
                      )}
                      {f.artifact_ids && f.artifact_ids.length > 0 && (
                        <div className="flex flex-wrap gap-1.5 font-mono text-[11px] text-muted-foreground">
                          {f.artifact_ids.map((id) => {
                            const a = byId.get(id)
                            return (
                              <span key={id} className="max-w-full truncate rounded bg-secondary px-1.5 py-0.5">
                                {a ? `${id} ${a.type}: ${defangText(a.value)}` : id}
                              </span>
                            )
                          })}
                        </div>
                      )}
                    </li>
                  )
                })}
              </ol>
            </div>
          )
        })}
      </CardContent>
    </Card>
  )
}

// ---- headers and body -----------------------------------------------------------

export function HeadersSection({
  headers,
  needles,
  headerKeys,
}: {
  headers: MessageDetail["headers"]
  needles: Needle[]
  headerKeys: Map<string, string[]>
}) {
  const { t } = useTranslation()
  const { findings, setActive, select } = useHighlight()
  return (
    <Card>
      <CardHeader title={t("message.headers")} icon={ScrollTextIcon} count={headers.length} />
      <CardContent>
        {headers.length ? (
          <div className="max-h-[28rem] overflow-auto rounded-lg border bg-row">
            <table className="w-full font-mono text-xs">
              <tbody className="divide-y align-top">
                {headers.map((h, i) => {
                  const keys = headerKeys.get(h.name.toLowerCase()) ?? []
                  const top = topFinding(keys, findings)
                  return (
                    <tr key={i} className={cn(top && "bg-row-hover")} data-header-finding={keys.join(" ") || undefined}>
                      <td className="relative w-44 py-1.5 pr-3 pl-3 font-medium break-all text-muted-foreground">
                        {top && (
                          <span className={cn("absolute inset-y-0 left-0 w-1", TONE_FILL[SEV_TONE[top.severity]])} />
                        )}
                        {h.name}
                        {top && (
                          <button
                            type="button"
                            onClick={() => select(keys[0])}
                            onMouseEnter={() => setActive(keys[0])}
                            onMouseLeave={() => setActive(null)}
                            className={cn(
                              "mt-1 block text-left text-[10px] font-semibold hover:underline",
                              TONE_TEXT[SEV_TONE[top.severity]]
                            )}
                          >
                            {keys.map((k) => findings.get(k)?.rule_id).join(", ")}
                          </button>
                        )}
                      </td>
                      <td className="py-1.5 pr-3">
                        <span className="inline-flex min-w-0 items-start gap-1">
                          <span className="break-all whitespace-pre-wrap">
                            <HighlightedText text={h.value} occ={findOccurrences(h.value, needles)} />
                          </span>
                          {containsUrl(h.value) && <CopyButton value={h.value} />}
                        </span>
                      </td>
                    </tr>
                  )
                })}
              </tbody>
            </table>
          </div>
        ) : (
          <EmptyState title={t("message.noHeaders")} className="py-8" />
        )}
      </CardContent>
    </Card>
  )
}

export function BodySection({ body, needles }: { body?: string; needles: Needle[] }) {
  const { t } = useTranslation()
  const occ = React.useMemo(() => (body ? findOccurrences(body, needles) : []), [body, needles])
  return (
    <Card>
      <CardHeader
        title={t("message.body")}
        icon={FileTextIcon}
        action={body ? <CopyButton value={body} label={t("message.copyBody")} /> : undefined}
      />
      <CardContent>
        {body ? (
          <pre
            className="max-h-[36rem] overflow-auto rounded-lg border bg-row p-4 font-mono text-xs leading-relaxed break-words whitespace-pre-wrap"
            data-testid="body-text"
          >
            <HighlightedText text={body} occ={occ} />
          </pre>
        ) : (
          <EmptyState title={t("message.noBody")} className="py-8">
            {t("message.noBodyText")}
          </EmptyState>
        )}
      </CardContent>
    </Card>
  )
}

// ---- artifacts -----------------------------------------------------------------

const TYPE_ORDER = ["url", "domain", "email", "ip", "attachment", "hash", "qr", "text"] as const
type ArtifactType = (typeof TYPE_ORDER)[number]
const isArtifactType = (s: string): s is ArtifactType => (TYPE_ORDER as readonly string[]).includes(s)

function ArtifactValue({ a }: { a: Artifact }) {
  switch (a.type) {
    case "url":
      return <DefangedUrl value={a.value} />
    case "domain":
      return <DefangedDomain value={a.value} />
    case "qr":
      return <DefangedText value={a.value} className="font-mono" />
    case "text":
      return (
        <pre className="max-h-48 overflow-auto rounded bg-head p-2 font-mono text-[11px] break-words whitespace-pre-wrap">
          {defangText(a.value)}
        </pre>
      )
    default:
      return <span className="font-mono [overflow-wrap:anywhere]">{a.value}</span>
  }
}

/** Attributes as small chips; long values are cut, the full value is in the tooltip. */
function Attrs({ attrs }: { attrs?: Record<string, string> }) {
  const e = Object.entries(attrs ?? {})
  if (!e.length) return null
  return (
    <>
      {e.map(([k, v]) => {
        const shown = defangText(v)
        return (
          <span
            key={k}
            className="inline-flex max-w-full min-w-0 items-baseline rounded bg-head px-1.5 py-0.5"
            title={shown}
          >
            <span className="shrink-0 text-muted-foreground">{k}=</span>
            <span className="max-w-[28ch] min-w-0 truncate text-label">{shown}</span>
          </span>
        )
      })}
    </>
  )
}

/**
 * One artifact per row: the value on its own full-width line, then a compact
 * line with id, location, source, the normalized form when it differs, and
 * attributes. In a wide container the metadata moves to a right column.
 */
function ArtifactRow({ a }: { a: Artifact }) {
  const { t } = useTranslation()
  const norm =
    a.type !== "text" && a.normalized && a.normalized !== a.value
      ? defangText(a.type === "domain" ? a.normalized.replace(/\./g, "[.]") : a.normalized)
      : undefined
  return (
    <li className="flex flex-col gap-1.5 px-3 py-2.5 @4xl:grid @4xl:grid-cols-[minmax(0,1fr)_minmax(14rem,22rem)] @4xl:gap-4">
      <div className="min-w-0 text-xs">
        <ArtifactValue a={a} />
      </div>
      <div className="flex min-w-0 flex-wrap items-center gap-x-3 gap-y-1 font-mono text-[11px] text-muted-foreground @4xl:content-start">
        <span className="text-label">{a.id}</span>
        {a.location && <span className="min-w-0 break-all">{t("message.in", { location: a.location })}</span>}
        {a.source && <span>{t("message.by", { source: a.source })}</span>}
        {norm && (
          <span className="min-w-0 basis-full [overflow-wrap:anywhere]">
            {rich(t("message.normalized", { value: slot("v") }), { v: <span className="text-label">{norm}</span> })}
          </span>
        )}
        <Attrs attrs={a.attrs} />
      </div>
    </li>
  )
}

export function ArtifactsSection({ artifacts }: { artifacts: Artifact[] }) {
  const { t } = useTranslation()
  const groups = React.useMemo(() => {
    const g = new Map<string, Artifact[]>()
    for (const a of artifacts) g.set(a.type, [...(g.get(a.type) ?? []), a])
    const rank = (s: string) => (isArtifactType(s) ? TYPE_ORDER.indexOf(s) : -1)
    return [...g.entries()].sort(([a], [b]) => rank(a) - rank(b))

  }, [artifacts])
  return (
    <Card>
      <CardHeader title={t("message.artifacts")} icon={PaperclipIcon} count={artifacts.length} />
      <CardContent>
        {!artifacts.length ? (
          <EmptyState title={t("message.noArtifacts")} className="py-8">
            {t("message.noArtifactsText")}
          </EmptyState>
        ) : (
          <Tabs defaultValue={groups[0][0]}>
            <TabsList className="h-auto flex-wrap">
              {groups.map(([type, list]) => (
                <TabsTrigger key={type} value={type}>
                  {isArtifactType(type) ? t(`message.artifactType.${type}`) : type}{" "}
                  <span className="font-mono text-xs font-normal text-muted-foreground">{list.length}</span>
                </TabsTrigger>
              ))}
            </TabsList>
            {groups.map(([type, list]) => (
              <TabsContent key={type} value={type}>
                <ul className="flex flex-col divide-y rounded-lg border bg-row">
                  {list.map((a) => (
                    <ArtifactRow key={a.id} a={a} />
                  ))}
                </ul>
              </TabsContent>
            ))}
          </Tabs>
        )}
      </CardContent>
    </Card>
  )
}

// ---- secondary: processing and connection ---------------------------------------

/** A plugin metric; other names are the plugin's own keys, shown as they are. */
function metricText(t: TFunction, k: string, v: number): string {
  if (k === "cost_usd") return t("message.cost", { value: fmtUsd(v) })
  if (k === "latency_ms") return t("message.latency", { value: fmtMs(v) })
  if (k === "cache_hit") return v ? t("message.cacheHit") : t("message.cacheMiss")
  return `${k}=${Number.isInteger(v) ? v : v.toFixed(3)}`
}

function RunStatus({ r }: { r: PluginRun }) {
  const { t } = useTranslation()
  if (r.error)
    return (
      <span className="inline-flex items-center gap-1 text-tone-red">
        <XCircleIcon className="size-3.5 shrink-0" /> {t("message.runError")}
      </span>
    )
  if (r.skipped)
    return (
      <span className="inline-flex items-center gap-1 text-muted-foreground">
        <CircleSlashIcon className="size-3.5 shrink-0" /> {t("message.runSkipped")}
      </span>
    )
  return (
    <span className="inline-flex items-center gap-1 text-tone-green">
      <CheckCircle2Icon className="size-3.5 shrink-0" /> {t("message.runRan")}
    </span>
  )
}

export function TimelineSection({ runs }: { runs: PluginRun[] }) {
  const { t } = useTranslation()
  const maxMs = Math.max(...runs.map((r) => r.duration_ms), 1)
  const total = runs.reduce((s, r) => s + r.duration_ms, 0)
  const cost = runs.reduce((s, r) => s + (r.metrics?.cost_usd ?? 0), 0)
  const errors = runs.filter((r) => r.error).length
  const skipped = runs.filter((r) => r.skipped).length
  const summary = runs.length ? (
    <>
      {t("message.plugins", { count: runs.length })} · {fmtMs(total)}
      {cost ? ` · ${fmtUsd(cost)}` : ""}
      {skipped ? ` · ${t("message.skipped", { count: skipped })}` : ""}
      {errors ? <span className="text-tone-red"> · {t("message.errors", { count: errors })}</span> : null}
    </>
  ) : (
    t("message.noRuns")
  )
  return (
    <Collapsible title={t("message.processing")} icon={ActivityIcon} summary={summary}>
      {!runs.length ? (
        <EmptyState title={t("message.noRunsTitle")} className="py-6" />
      ) : (
        <ol className="flex flex-col divide-y rounded-lg border bg-row text-xs">
          {runs.map((r, i) => (
            <li
              key={`${r.plugin}-${i}`}
              className="grid grid-cols-[1.25rem_7rem_5.5rem_minmax(4.5rem,auto)_1fr] items-start gap-2 px-3 py-2"
            >
              <span className="font-mono text-muted-foreground tabular-nums">{i + 1}</span>
              <span className="truncate font-mono font-medium">{r.plugin}</span>
              <span className="text-muted-foreground">{r.phase}</span>
              <RunStatus r={r} />
              <div className="flex min-w-0 flex-col gap-1">
                <div className="flex items-center gap-2">
                  <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                    {/* Width via the style prop (CSSOM): allowed by the CSP. */}
                    <div
                      className={cn(
                        "h-full rounded-full",
                        r.error ? "bg-tone-red" : r.skipped ? "bg-muted-foreground/30" : "bg-brand"
                      )}
                      style={{ width: `${Math.max(1, (r.duration_ms / maxMs) * 100)}%` }}
                    />
                  </div>
                  <span className="w-16 shrink-0 text-right font-mono tabular-nums">{fmtMs(r.duration_ms)}</span>
                </div>
                <div className="flex flex-wrap gap-x-3 font-mono text-[11px] text-muted-foreground">
                  {!r.skipped && !r.error && (
                    <span>{t("message.runResult", { findings: r.findings ?? 0, score: r.score ?? 0 })}</span>
                  )}
                  {Object.entries(r.metrics ?? {}).map(([k, v]) => (
                    <span key={k}>{metricText(t, k, v)}</span>
                  ))}
                </div>
                {r.skipped && <div className="break-words text-muted-foreground">{t("message.why", { reason: r.skipped })}</div>}
                {r.error && <div className="font-mono break-words text-tone-red">{r.error}</div>}
              </div>
            </li>
          ))}
        </ol>
      )}
    </Collapsible>
  )
}

export function ConnectionSection({ m }: { m: MessageDetail }) {
  const { t } = useTranslation()
  const e = m.envelope
  const ann = Object.entries(m.annotations).sort(([a], [b]) => a.localeCompare(b))
  return (
    <Collapsible
      title={t("message.connection")}
      icon={NetworkIcon}
      summary={`${e.client_ip || m.client_ip || t("message.unknownClient")} · ${e.tls ? t("message.tls") : t("message.noTls")} · ${fmtBytes(m.size)}`}
    >
      <div className="grid gap-x-8 gap-y-2 lg:grid-cols-2">
        <dl className="divide-y text-sm">
          <KV k={t("message.received")}>{fmtDateTime(m.received_at)}</KV>
          <KV k={t("message.direction")}>
            <DirectionBadge value={m.direction} />{" "}
            {m.direction === "outbound" ? t("direction.outbound") : m.direction === "inbound" ? t("direction.inbound") : m.direction}
          </KV>
          <KV k={t("message.client")} mono>
            {e.client_ip || m.client_ip || "-"}
            {e.client_hostname ? ` (${e.client_hostname})` : ""}
          </KV>
          <KV k={t("message.helo")} mono>
            {e.helo || "-"}
          </KV>
          <KV k={t("message.tls")} mono>
            {e.tls ? `${e.tls_version ?? t("common.yes")} ${e.tls_cipher ?? ""}` : t("common.no")}
          </KV>
          {e.auth_user && (
            <KV k={t("message.saslUser")} mono>
              {e.auth_user}
            </KV>
          )}
          <KV k={t("message.recipients")} mono>
            {(e.rcpt_to ?? m.rcpt_to).join(", ")}
          </KV>
          <KV k={t("message.size")}>{fmtBytes(m.size)}</KV>
          <KV k={t("message.queueId")} mono>
            {m.queue_id || "-"}
          </KV>
        </dl>
        <div>
          <Label>{t("message.annotations")}</Label>
          {ann.length ? (
            <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 font-mono text-[11px]">
              {ann.map(([k, v]) => (
                <React.Fragment key={k}>
                  <dt className="text-muted-foreground">{k}</dt>
                  <dd className="min-w-0 break-words">
                    <DefangedText value={v} />
                  </dd>
                </React.Fragment>
              ))}
            </dl>
          ) : (
            <span className="text-sm text-muted-foreground">{t("common.none")}</span>
          )}
        </div>
      </div>
    </Collapsible>
  )
}

// ---- the whole view ------------------------------------------------------------

/**
 * The message, most important first: what was decided and why (score,
 * sender, findings), then the evidence (headers, body, artifacts), then the
 * processing details, collapsed.
 */
export function MessageDetailView({
  message: m,
  thresholds,
  actions,
  senderAction,
  findingExtra,
}: {
  message: MessageDetail
  thresholds?: Thresholds
  actions?: React.ReactNode
  /** Beside the sender, e.g. blocking it. */
  senderAction?: React.ReactNode
  /** Beside a finding's rule ID, e.g. a link to what it matched. */
  findingExtra?: (f: Finding) => React.ReactNode
}) {
  const { t } = useTranslation()
  const findings = React.useMemo(() => new Map(m.findings.map((f, i) => [String(i), f])), [m.findings])
  const [active, setActive] = React.useState<string | null>(null)
  const [selected, setSelected] = React.useState<string | null>(null)
  const { needles, headerKeys } = useFindingTargets(m)

  const select = React.useCallback((key: string) => {
    setSelected(key)
    const el = document.getElementById(findingDomId(key))
    el?.scrollIntoView?.({ block: "center", behavior: "smooth" })
    el?.focus({ preventScroll: true })
  }, [])

  // How often each finding is marked in headers and body.
  const counts = React.useMemo(() => {
    const c = new Map<string, number>()
    const add = (text: string) => {
      for (const o of findOccurrences(text, needles)) c.set(o.key, (c.get(o.key) ?? 0) + 1)
    }
    if (m.body_text) add(m.body_text)
    for (const h of m.headers) add(h.value)
    for (const keys of headerKeys.values()) for (const k of keys) c.set(k, (c.get(k) ?? 0) + 1)
    return c
  }, [m.body_text, m.headers, needles, headerKeys])

  const ctx = React.useMemo<Highlight>(
    () => ({ findings, active, setActive, selected, select }),
    [findings, active, selected, select]
  )

  return (
    <HighlightContext.Provider value={ctx}>
      <div className="@container flex flex-col gap-4">
        <div className="flex flex-wrap items-start gap-x-6 gap-y-3">
          <div className="min-w-0 flex-1">
            <h2 className="text-xl leading-snug font-medium break-words" data-testid="subject">
              {m.subject || <span className="text-muted-foreground italic">{t("common.noSubject")}</span>}
            </h2>
            <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-muted-foreground">
              <DirectionBadge value={m.direction} />
              <span className="whitespace-nowrap">{fmtDateTime(m.received_at)}</span>
              <span className="min-w-0 break-all">
                {rich(t("message.to", { rcpt: slot("r") }), {
                  r: <span className="font-mono text-label">{m.rcpt_to.join(", ")}</span>,
                })}
              </span>
              <span className="font-mono" title={t("message.id")}>
                {m.id}
              </span>
            </div>
          </div>
          {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
        </div>
        <div className="grid items-start gap-3 @5xl:grid-cols-[3fr_2fr]">
          <ScoreCard m={m} thresholds={thresholds} />
          <SenderCard m={m} action={senderAction} />
        </div>
        <FindingsSection m={m} counts={counts} extra={findingExtra} />
        <HeadersSection headers={m.headers} needles={needles} headerKeys={headerKeys} />
        <BodySection body={m.body_text} needles={needles} />
        <ArtifactsSection artifacts={m.artifacts} />
        <TimelineSection runs={m.runs} />
        <ConnectionSection m={m} />
      </div>
    </HighlightContext.Provider>
  )
}
