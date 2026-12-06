import { BlocksIcon, GlobeIcon, ScaleIcon } from "lucide-react"

import type { Disposition } from "@/api/client"
import { usePolicy } from "@/api/hooks"
import { Chip, DispositionBadge, StatusDot } from "@/components/badges"
import { Callout, Page, PageHeader } from "@/components/page"
import { EmptyState, ErrorState, LoadingBlock } from "@/components/states"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { fmtMs } from "@/lib/format"
import { cn } from "@/lib/utils"

function Zone({ d, range, text }: { d: Disposition; range: string; text: string }) {
  return (
    <div className="flex items-start gap-3 rounded-md border bg-row px-3 py-2.5">
      <DispositionBadge value={d} className="w-24 justify-center" />
      <div className="min-w-0">
        <div className="font-mono text-sm">{range}</div>
        <div className="text-xs text-muted-foreground">{text}</div>
      </div>
    </div>
  )
}

export function PolicyPage() {
  const q = usePolicy()
  const header = (
    <PageHeader
      crumbs={[{ label: "Overview", to: "/" }, { label: "Policy" }]}
      title="Policy"
      description="The configuration in force: how scores become verdicts, which domains are local, and the plugin pipeline."
    />
  )
  if (q.isPending)
    return (
      <Page>
        {header}
        <div className="grid gap-6 lg:grid-cols-2">
          <LoadingBlock className="h-56" />
          <LoadingBlock className="h-56" />
        </div>
        <LoadingBlock className="h-64" />
      </Page>
    )
  if (q.isError)
    return (
      <Page>
        {header}
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    )
  const p = q.data
  const t = p.thresholds
  const v = (n?: number) => (n === undefined ? "?" : String(n))
  return (
    <Page>
      {header}
      <Callout>
        Read-only. Change these values in the gateway&apos;s configuration file and restart the gateway; the console
        has no write access to the configuration.
      </Callout>
      <div className="grid gap-6 lg:grid-cols-[3fr_2fr]">
        <Card>
          <CardHeader title="Thresholds" icon={ScaleIcon}>
            <span className="text-xs text-muted-foreground">the verdict for a message&apos;s total score</span>
          </CardHeader>
          <CardContent className="grid gap-2 sm:grid-cols-2">
            <Zone d="accept" range={`score < ${v(t.tag)}`} text="Delivered unchanged." />
            <Zone d="tag" range={`${v(t.tag)} ≤ score < ${v(t.quarantine)}`} text="Delivered with X-Mailgate headers." />
            <Zone
              d="quarantine"
              range={`${v(t.quarantine)} ≤ score < ${v(t.reject)}`}
              text="Held; an operator releases or deletes it."
            />
            <Zone d="reject" range={`score ≥ ${v(t.reject)}`} text="Refused during the SMTP session." />
          </CardContent>
        </Card>
        <Card>
          <CardHeader title="Local domains" icon={GlobeIcon} count={p.local_domains?.length ?? 0}>
            <span className="text-xs text-muted-foreground">mail to these is inbound</span>
          </CardHeader>
          <CardContent>
            {p.local_domains?.length ? (
              <ul className="flex flex-wrap gap-2">
                {p.local_domains.map((d) => (
                  <li key={d}>
                    <Chip tone="gray" className="font-mono">
                      {d}
                    </Chip>
                  </li>
                ))}
              </ul>
            ) : (
              <span className="text-sm text-muted-foreground">
                None configured: every message counts as outbound.
              </span>
            )}
          </CardContent>
        </Card>
      </div>
      <Card>
        <CardHeader title="Plugins" icon={BlocksIcon} count={p.plugins.length}>
          <span className="text-xs text-muted-foreground">in configuration order; phases run extract → expensive</span>
        </CardHeader>
        <CardContent>
          {!p.plugins.length ? (
            <EmptyState title="No plugins are configured" icon={BlocksIcon} className="py-8">
              The configuration file has no entries under <code className="font-mono">plugins:</code>.
            </EmptyState>
          ) : (
            <Table>
              <TableHeader>
                <tr>
                  <TableHead className="w-10 text-right">#</TableHead>
                  <TableHead>Name</TableHead>
                  <TableHead>Phase</TableHead>
                  <TableHead>State</TableHead>
                  <TableHead className="text-right">Timeout</TableHead>
                  <TableHead>On error</TableHead>
                  <TableHead>Runs when</TableHead>
                  <TableHead>May block</TableHead>
                  <TableHead className="text-right">Max score</TableHead>
                </tr>
              </TableHeader>
              <TableBody>
                {p.plugins.map((pl, i) => (
                  <TableRow key={`${pl.name}-${i}`} className={cn(pl.enabled === false && "text-muted-foreground")}>
                    <TableCell className="text-right font-mono text-xs text-muted-foreground">{i + 1}</TableCell>
                    <TableCell>
                      <span className="font-mono font-semibold">{pl.name}</span>
                      <Chip tone="gray" className="ml-2 h-5 px-1.5 font-mono text-[11px]">
                        {pl.type}
                      </Chip>
                    </TableCell>
                    <TableCell>{pl.phase}</TableCell>
                    <TableCell>
                      {pl.enabled === false ? (
                        <StatusDot tone="gray">disabled</StatusDot>
                      ) : (
                        <StatusDot tone="green">enabled</StatusDot>
                      )}
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs">{fmtMs(pl.timeout_ms)}</TableCell>
                    <TableCell className="font-mono text-xs">{pl.on_error || "—"}</TableCell>
                    <TableCell className="max-w-xs font-mono text-xs break-words whitespace-normal">
                      {pl.when || <span className="text-muted-foreground">always</span>}
                    </TableCell>
                    <TableCell>
                      {pl.allow_blocking ? <Chip tone="red">yes</Chip> : <span className="text-muted-foreground">no</span>}
                    </TableCell>
                    <TableCell className="text-right font-mono text-xs">{pl.max_score || "—"}</TableCell>
                  </TableRow>
                ))}
              </TableBody>
            </Table>
          )}
        </CardContent>
      </Card>
    </Page>
  )
}
