import * as React from "react"
import { AlertTriangleIcon, CheckCircle2Icon, CircleSlashIcon, XCircleIcon } from "lucide-react"

import type { Artifact, Finding, MessageDetail, PluginRun, PolicyView, Severity } from "@/api/client"
import { SEVERITIES } from "@/api/client"
import { DirectionBadge, DispositionBadge, SeverityBadge, StateBadge } from "@/components/badges"
import { CopyButton } from "@/components/copy-button"
import { DefangedDomain, DefangedText, DefangedUrl } from "@/components/defanged"
import { EmptyState } from "@/components/states"
import { Card, CardContent, CardHeader, CardTitle } from "@/components/ui/card"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { defangText } from "@/lib/defang"
import { domainOf, fmtBytes, fmtDateTime, fmtMs, fmtUsd, parseAddress } from "@/lib/format"
import { cn } from "@/lib/utils"

// SECURITY: every string of a MessageDetail except the gateway's own enums
// and numbers comes from the message and is attacker-controlled. It is only
// ever rendered as a React text child (escaped), never as markup, never as
// an href or src. URLs are defanged. Keep it that way: no raw-HTML props,
// no <a href={...}> with message data (a test checks the first).

type Thresholds = PolicyView["thresholds"]

function Section({
  title,
  count,
  children,
  className,
  action,
}: {
  title: string
  count?: number
  children: React.ReactNode
  className?: string
  action?: React.ReactNode
}) {
  return (
    <Card size="sm" className={cn("gap-2", className)}>
      <CardHeader className="flex flex-row items-center gap-2">
        <CardTitle className="text-sm">{title}</CardTitle>
        {count !== undefined && <span className="font-mono text-xs text-muted-foreground">{count}</span>}
        {action && <div className="ml-auto">{action}</div>}
      </CardHeader>
      <CardContent className="min-w-0">{children}</CardContent>
    </Card>
  )
}

function KV({ k, children, mono }: { k: string; children: React.ReactNode; mono?: boolean }) {
  return (
    <>
      <dt className="text-muted-foreground">{k}</dt>
      <dd className={cn("min-w-0 break-words", mono && "font-mono")}>{children}</dd>
    </>
  )
}

// ---- sender ------------------------------------------------------------------

function header(m: MessageDetail, name: string): string | undefined {
  const lower = name.toLowerCase()
  return m.headers.find((h) => h.name.toLowerCase() === lower)?.value
}

export function SenderCard({ m }: { m: MessageDetail }) {
  const shown = parseAddress(m.header_from ?? header(m, "From"))
  const envelope = m.envelope.mail_from ?? m.mail_from
  const replyTo = header(m, "Reply-To")
  const warnings: string[] = []
  const shownDomain = domainOf(shown.address)
  const envDomain = domainOf(envelope ?? "")
  if (shownDomain && envDomain && shownDomain !== envDomain) {
    warnings.push(`The From domain (${shownDomain}) differs from the envelope sender domain (${envDomain}).`)
  }
  const nameAddr = /[^\s<>"]+@[^\s<>"]+/.exec(shown.name)?.[0]
  if (nameAddr && nameAddr.toLowerCase() !== shown.address.toLowerCase()) {
    warnings.push(`The display name contains another address (${nameAddr}).`)
  }
  if (replyTo) {
    const r = parseAddress(replyTo)
    if (r.address && domainOf(r.address) !== shownDomain) {
      warnings.push(`Replies go to a different domain (${domainOf(r.address)}).`)
    }
  }
  const auth = ["auth.spf", "auth.dkim", "auth.dmarc"]
    .map((k) => [k.slice(5), m.annotations[k]] as const)
    .filter(([, v]) => v)

  return (
    <Section title="Sender">
      <div className="flex flex-col gap-3 text-xs">
        <div>
          <div className="mb-1 text-[11px] tracking-wide text-muted-foreground uppercase">As the recipient sees it</div>
          <div className="text-base leading-snug font-medium break-words" data-testid="display-name">
            {shown.name || <span className="text-muted-foreground italic">(no display name)</span>}
          </div>
          <div className="font-mono break-all" data-testid="from-address">
            {shown.address || "—"}
          </div>
        </div>
        <div>
          <div className="mb-1 text-[11px] tracking-wide text-muted-foreground uppercase">Envelope sender (MAIL FROM)</div>
          <div className="font-mono break-all">{envelope || "<>"}</div>
        </div>
        {replyTo && (
          <div>
            <div className="mb-1 text-[11px] tracking-wide text-muted-foreground uppercase">Reply-To</div>
            <div className="font-mono break-all">{replyTo}</div>
          </div>
        )}
        {auth.length > 0 && (
          <div className="flex flex-wrap gap-1.5">
            {auth.map(([k, v]) => (
              <span
                key={k}
                className={cn(
                  "rounded border px-1.5 py-0.5 font-mono text-[11px]",
                  v === "pass" ? "border-disp-accept/40 text-disp-accept" : "border-disp-reject/40 text-disp-reject"
                )}
              >
                {k}={v}
              </span>
            ))}
          </div>
        )}
        {warnings.map((w) => (
          <div key={w} className="flex items-start gap-1.5 text-disp-quarantine">
            <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0" />
            <span className="break-words">{w}</span>
          </div>
        ))}
      </div>
    </Section>
  )
}

// ---- score -------------------------------------------------------------------

export function ScoreCard({ m, thresholds }: { m: MessageDetail; thresholds?: Thresholds }) {
  const tag = thresholds?.tag
  const quar = thresholds?.quarantine
  const rej = thresholds?.reject
  const known = tag !== undefined && quar !== undefined && rej !== undefined
  const max = Math.max(known ? rej * 1.25 : 25, m.score + 2)
  const pct = (v: number) => `${Math.min(100, Math.max(0, (v / max) * 100))}%`
  // Widths and positions go through React's style prop (CSSOM), which the
  // Content-Security-Policy allows; style="" attributes in HTML would not be.
  return (
    <Section title="Score">
      <div className="flex flex-col gap-3 text-xs">
        <div className="flex items-baseline gap-2">
          <span className="font-mono text-3xl font-semibold tabular-nums">{m.score}</span>
          <DispositionBadge value={m.disposition} />
          {m.reason && <span className="truncate font-mono text-muted-foreground">{m.reason}</span>}
        </div>
        {known ? (
          <div className="flex flex-col gap-1">
            <div className="relative h-3 w-full overflow-hidden rounded-full bg-muted" aria-hidden>
              <div className="absolute inset-y-0 left-0 bg-disp-accept/50" style={{ width: pct(tag) }} />
              <div
                className="absolute inset-y-0 bg-disp-tag/50"
                style={{ left: pct(tag), width: `calc(${pct(quar)} - ${pct(tag)})` }}
              />
              <div
                className="absolute inset-y-0 bg-disp-quarantine/50"
                style={{ left: pct(quar), width: `calc(${pct(rej)} - ${pct(quar)})` }}
              />
              <div className="absolute inset-y-0 right-0 bg-disp-reject/50" style={{ left: pct(rej) }} />
              <div className="absolute inset-y-[-2px] w-1 rounded bg-foreground" style={{ left: pct(m.score) }} />
            </div>
            <div className="relative h-4 font-mono text-[10px] text-muted-foreground">
              <span className="absolute -translate-x-1/2" style={{ left: pct(tag) }}>
                tag {tag}
              </span>
              <span className="absolute -translate-x-1/2" style={{ left: pct(quar) }}>
                quar {quar}
              </span>
              <span className="absolute -translate-x-1/2" style={{ left: pct(rej) }}>
                reject {rej}
              </span>
            </div>
          </div>
        ) : (
          <div className="text-muted-foreground">Thresholds unavailable.</div>
        )}
        <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1">
          <KV k="Findings">{m.findings_count}</KV>
          <KV k="Top severity">
            <SeverityBadge value={m.top_severity} />
          </KV>
          {m.state !== "none" && (
            <KV k="Quarantine">
              <StateBadge value={m.state} />
            </KV>
          )}
        </dl>
      </div>
    </Section>
  )
}

// ---- envelope ----------------------------------------------------------------

export function EnvelopeCard({ m }: { m: MessageDetail }) {
  const e = m.envelope
  return (
    <Section title="Connection">
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-1 text-xs">
        <KV k="Received">{fmtDateTime(m.received_at)}</KV>
        <KV k="Direction">
          <DirectionBadge value={m.direction} /> {m.direction}
        </KV>
        <KV k="Client" mono>
          {e.client_ip || m.client_ip || "—"}
          {e.client_hostname ? ` (${e.client_hostname})` : ""}
        </KV>
        <KV k="HELO" mono>
          {e.helo || "—"}
        </KV>
        <KV k="TLS" mono>
          {e.tls ? `${e.tls_version ?? "yes"} ${e.tls_cipher ?? ""}` : "no"}
        </KV>
        {e.auth_user && (
          <KV k="SASL user" mono>
            {e.auth_user}
          </KV>
        )}
        <KV k="Recipients" mono>
          {(e.rcpt_to ?? m.rcpt_to).join(", ")}
        </KV>
        <KV k="Size">{fmtBytes(m.size)}</KV>
        <KV k="Queue ID" mono>
          {m.queue_id || "—"}
        </KV>
      </dl>
    </Section>
  )
}

// ---- findings (audit-log style) -----------------------------------------------

const SEV_TEXT: Record<Severity, string> = {
  info: "text-sev-info",
  notice: "text-sev-notice",
  warning: "text-sev-warning",
  error: "text-sev-error",
  critical: "text-sev-critical",
}

function sevRank(s: Severity): number {
  return SEVERITIES.indexOf(s)
}

export function FindingsSection({ m }: { m: MessageDetail }) {
  const byId = React.useMemo(() => new Map(m.artifacts.map((a) => [a.id, a])), [m.artifacts])
  const groups = React.useMemo(() => {
    const g = new Map<string, Finding[]>()
    for (const f of m.findings) g.set(f.plugin, [...(g.get(f.plugin) ?? []), f])
    for (const list of g.values()) list.sort((a, b) => sevRank(b.severity) - sevRank(a.severity) || b.score - a.score)
    // Plugins in pipeline order where known.
    const order = m.runs.map((r) => r.plugin)
    return [...g.entries()].sort(
      ([a], [b]) => (order.indexOf(a) + 1 || 1e9) - (order.indexOf(b) + 1 || 1e9)
    )
  }, [m.findings, m.runs])

  if (!m.findings.length) {
    return (
      <Section title="Findings" count={0}>
        <EmptyState title="No findings" icon={CheckCircle2Icon}>
          No plugin reported anything about this message.
        </EmptyState>
      </Section>
    )
  }

  return (
    <Section title="Findings" count={m.findings.length}>
      <div className="flex flex-col gap-3 font-mono text-xs" data-testid="findings">
        {groups.map(([plugin, list]) => {
          const total = list.reduce((s, f) => s + f.score, 0)
          return (
            <div key={plugin} className="overflow-hidden rounded-md border">
              <div className="flex items-center gap-2 border-b bg-muted/50 px-2 py-1">
                <span className="text-muted-foreground">--- plugin</span>
                <span className="font-semibold">{plugin}</span>
                <span className="text-muted-foreground">
                  {list.length} finding{list.length === 1 ? "" : "s"}, score +{total} ---
                </span>
              </div>
              <ol className="divide-y">
                {list.map((f, i) => (
                  <li key={`${f.rule_id}-${i}`} className="flex flex-col gap-0.5 px-2 py-1.5">
                    <div className="flex flex-wrap items-baseline gap-x-2">
                      <span className={cn("uppercase", SEV_TEXT[f.severity])}>[{f.severity}]</span>
                      <span className="font-semibold">{f.rule_id}</span>
                      <span className="tabular-nums">+{f.score}</span>
                      {f.action && f.action !== "none" && (
                        <span className="text-disp-reject">action={f.action}</span>
                      )}
                      <span className="font-sans break-words">{f.title}</span>
                    </div>
                    {f.evidence && (
                      <div className="flex gap-2 pl-4">
                        <span className="shrink-0 text-muted-foreground">evidence:</span>
                        <DefangedText value={f.evidence} className="min-w-0" />
                      </div>
                    )}
                    {f.artifact_ids && f.artifact_ids.length > 0 && (
                      <div className="flex flex-wrap gap-x-3 pl-4 text-muted-foreground">
                        <span>artifacts:</span>
                        {f.artifact_ids.map((id) => {
                          const a = byId.get(id)
                          return (
                            <span key={id} title={a ? defangText(a.value) : undefined}>
                              {id}
                              {a ? ` (${a.type})` : ""}
                            </span>
                          )
                        })}
                      </div>
                    )}
                  </li>
                ))}
              </ol>
            </div>
          )
        })}
      </div>
    </Section>
  )
}

// ---- plugin timeline -----------------------------------------------------------

function metricText(k: string, v: number): string {
  if (k === "cost_usd") return `cost ${fmtUsd(v)}`
  if (k === "latency_ms") return `latency ${fmtMs(v)}`
  if (k === "cache_hit") return v ? "cache hit" : "cache miss"
  return `${k}=${Number.isInteger(v) ? v : v.toFixed(3)}`
}

function RunStatus({ r }: { r: PluginRun }) {
  if (r.error)
    return (
      <span className="inline-flex items-center gap-1 text-disp-reject">
        <XCircleIcon className="size-3.5" /> error
      </span>
    )
  if (r.skipped)
    return (
      <span className="inline-flex items-center gap-1 text-muted-foreground">
        <CircleSlashIcon className="size-3.5" /> skipped
      </span>
    )
  return (
    <span className="inline-flex items-center gap-1 text-disp-accept">
      <CheckCircle2Icon className="size-3.5" /> ran
    </span>
  )
}

export function TimelineSection({ runs }: { runs: PluginRun[] }) {
  if (!runs.length) {
    return (
      <Section title="Plugin timeline" count={0}>
        <EmptyState title="No plugin runs recorded" />
      </Section>
    )
  }
  const maxMs = Math.max(...runs.map((r) => r.duration_ms), 1)
  const total = runs.reduce((s, r) => s + r.duration_ms, 0)
  const cost = runs.reduce((s, r) => s + (r.metrics?.cost_usd ?? 0), 0)
  return (
    <Section
      title="Plugin timeline"
      count={runs.length}
      action={
        <span className="font-mono text-xs text-muted-foreground">
          {fmtMs(total)} total{cost ? ` · ${fmtUsd(cost)}` : ""}
        </span>
      }
    >
      <div className="flex flex-col divide-y text-xs">
        {runs.map((r, i) => (
          <div key={`${r.plugin}-${i}`} className="grid grid-cols-[1.5rem_8rem_5rem_6rem_1fr] items-start gap-2 py-1.5">
            <span className="font-mono text-muted-foreground tabular-nums">{i + 1}</span>
            <span className="truncate font-mono font-medium">{r.plugin}</span>
            <span className="text-muted-foreground">{r.phase}</span>
            <RunStatus r={r} />
            <div className="flex min-w-0 flex-col gap-1">
              <div className="flex items-center gap-2">
                <div className="h-1.5 flex-1 overflow-hidden rounded-full bg-muted">
                  {/* Width via the style prop (CSSOM): allowed by the CSP. */}
                  <div
                    className={cn("h-full rounded-full", r.error ? "bg-disp-reject" : r.skipped ? "bg-muted-foreground/30" : "bg-primary/60")}
                    style={{ width: `${Math.max(1, (r.duration_ms / maxMs) * 100)}%` }}
                  />
                </div>
                <span className="w-16 shrink-0 text-right font-mono tabular-nums">{fmtMs(r.duration_ms)}</span>
              </div>
              <div className="flex flex-wrap gap-x-3 font-mono text-[11px] text-muted-foreground">
                {!r.skipped && !r.error && (
                  <span>
                    findings {r.findings ?? 0}, score +{r.score ?? 0}
                  </span>
                )}
                {Object.entries(r.metrics ?? {}).map(([k, v]) => (
                  <span key={k}>{metricText(k, v)}</span>
                ))}
              </div>
              {r.skipped && <div className="break-words text-muted-foreground">why: {r.skipped}</div>}
              {r.error && <div className="font-mono break-words text-disp-reject">{r.error}</div>}
            </div>
          </div>
        ))}
      </div>
    </Section>
  )
}

// ---- artifacts -----------------------------------------------------------------

const TYPE_ORDER = ["url", "domain", "email", "ip", "attachment", "hash", "qr", "text"]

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
        <pre className="max-h-48 overflow-auto rounded bg-muted/50 p-2 font-mono text-[11px] break-words whitespace-pre-wrap">
          {defangText(a.value)}
        </pre>
      )
    default:
      return <span className="font-mono break-all">{a.value}</span>
  }
}

function Attrs({ attrs }: { attrs?: Record<string, string> }) {
  const e = Object.entries(attrs ?? {})
  if (!e.length) return <span className="text-muted-foreground">—</span>
  return (
    <div className="flex flex-col font-mono text-[11px]">
      {e.map(([k, v]) => (
        <span key={k} className="break-all">
          <span className="text-muted-foreground">{k}=</span>
          {defangText(v)}
        </span>
      ))}
    </div>
  )
}

export function ArtifactsSection({ artifacts }: { artifacts: Artifact[] }) {
  const groups = React.useMemo(() => {
    const g = new Map<string, Artifact[]>()
    for (const a of artifacts) g.set(a.type, [...(g.get(a.type) ?? []), a])
    return [...g.entries()].sort(([a], [b]) => TYPE_ORDER.indexOf(a) - TYPE_ORDER.indexOf(b))
  }, [artifacts])
  if (!artifacts.length) {
    return (
      <Section title="Artifacts" count={0}>
        <EmptyState title="No artifacts" />
      </Section>
    )
  }
  return (
    <Section title="Artifacts" count={artifacts.length}>
      <Tabs defaultValue={groups[0][0]}>
        <TabsList>
          {groups.map(([type, list]) => (
            <TabsTrigger key={type} value={type} className="text-xs">
              {type} <span className="font-mono text-muted-foreground">{list.length}</span>
            </TabsTrigger>
          ))}
        </TabsList>
        {groups.map(([type, list]) => (
          <TabsContent key={type} value={type}>
            <div className="overflow-x-auto">
              <table className="w-full text-xs">
                <thead className="text-left text-muted-foreground">
                  <tr className="border-b">
                    <th className="w-10 py-1 pr-2 font-medium">ID</th>
                    <th className="py-1 pr-2 font-medium">Value</th>
                    {type !== "text" && <th className="py-1 pr-2 font-medium">Normalized</th>}
                    <th className="w-36 py-1 pr-2 font-medium">Location</th>
                    <th className="w-20 py-1 pr-2 font-medium">Source</th>
                    <th className="w-56 py-1 font-medium">Attributes</th>
                  </tr>
                </thead>
                <tbody className="divide-y align-top">
                  {list.map((a) => (
                    <tr key={a.id}>
                      <td className="py-1 pr-2 font-mono text-muted-foreground">{a.id}</td>
                      <td className="max-w-md py-1 pr-2">
                        <ArtifactValue a={a} />
                      </td>
                      {type !== "text" && (
                        <td className="max-w-xs py-1 pr-2 font-mono break-all">
                          {a.normalized && a.normalized !== a.value ? (
                            defangText(a.type === "domain" ? a.normalized.replace(/\./g, "[.]") : a.normalized)
                          ) : (
                            <span className="text-muted-foreground">=</span>
                          )}
                        </td>
                      )}
                      <td className="py-1 pr-2 font-mono break-all">{a.location || "—"}</td>
                      <td className="py-1 pr-2 font-mono">{a.source || "—"}</td>
                      <td className="py-1">
                        <Attrs attrs={a.attrs} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </TabsContent>
        ))}
      </Tabs>
    </Section>
  )
}

// ---- headers, body, annotations ------------------------------------------------

export function HeadersSection({ headers }: { headers: MessageDetail["headers"] }) {
  return (
    <Section title="Headers" count={headers.length}>
      {headers.length ? (
        <div className="max-h-96 overflow-auto">
          <table className="w-full font-mono text-[11px]">
            <tbody className="divide-y align-top">
              {headers.map((h, i) => (
                <tr key={i}>
                  <td className="w-48 py-0.5 pr-3 font-medium break-all text-muted-foreground">{h.name}</td>
                  <td className="py-0.5">
                    <DefangedText value={h.value} />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <EmptyState title="No headers recorded" />
      )}
    </Section>
  )
}

export function BodySection({ body }: { body?: string }) {
  return (
    <Section
      title="Body text"
      action={body ? <CopyButton value={body} label="Copy original body text" /> : undefined}
    >
      {body ? (
        <pre
          className="max-h-[32rem] overflow-auto rounded bg-muted/40 p-3 font-mono text-xs break-words whitespace-pre-wrap"
          data-testid="body-text"
        >
          {defangText(body)}
        </pre>
      ) : (
        <EmptyState title="No body text">The message had no text part, or it was not kept.</EmptyState>
      )}
    </Section>
  )
}

export function AnnotationsSection({ annotations }: { annotations: Record<string, string> }) {
  const e = Object.entries(annotations).sort(([a], [b]) => a.localeCompare(b))
  if (!e.length) return null
  return (
    <Section title="Annotations" count={e.length}>
      <dl className="grid grid-cols-[auto_1fr] gap-x-3 gap-y-0.5 font-mono text-[11px]">
        {e.map(([k, v]) => (
          <KV key={k} k={k}>
            <DefangedText value={v} />
          </KV>
        ))}
      </dl>
    </Section>
  )
}

// ---- the whole view ------------------------------------------------------------

export function MessageDetailView({
  message: m,
  thresholds,
  actions,
}: {
  message: MessageDetail
  thresholds?: Thresholds
  actions?: React.ReactNode
}) {
  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start gap-3">
        <div className="min-w-0 flex-1">
          <h2 className="text-lg leading-snug font-semibold break-words" data-testid="subject">
            {m.subject || <span className="text-muted-foreground italic">(no subject)</span>}
          </h2>
          <div className="mt-1 flex flex-wrap items-center gap-2 text-xs text-muted-foreground">
            <DispositionBadge value={m.disposition} />
            <StateBadge value={m.state} />
            <span className="font-mono">{m.id}</span>
            <span>{fmtDateTime(m.received_at)}</span>
          </div>
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
      <div className="grid gap-4 lg:grid-cols-3">
        <SenderCard m={m} />
        <ScoreCard m={m} thresholds={thresholds} />
        <EnvelopeCard m={m} />
      </div>
      <FindingsSection m={m} />
      <TimelineSection runs={m.runs} />
      <ArtifactsSection artifacts={m.artifacts} />
      <div className="grid gap-4 xl:grid-cols-2">
        <HeadersSection headers={m.headers} />
        <BodySection body={m.body_text} />
      </div>
      <AnnotationsSection annotations={m.annotations} />
    </div>
  )
}
