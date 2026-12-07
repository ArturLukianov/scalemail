import { GlobeIcon, ScaleIcon } from "lucide-react"

import type { Disposition } from "@/api/client"
import { usePolicy } from "@/api/hooks"
import { Chip, DispositionBadge } from "@/components/badges"
import { Page, PageHeader } from "@/components/page"
import { ErrorState, LoadingBlock } from "@/components/states"
import { Card, CardContent, CardHeader } from "@/components/ui/card"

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
      crumbs={[{ label: "Overview", to: "/" }, { label: "Verdicts" }]}
      title="Verdicts"
      description="Thresholds and local domains. Read-only, set in the configuration file."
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
      <div className="grid gap-6 lg:grid-cols-[3fr_2fr]">
        <Card>
          <CardHeader title="Thresholds" icon={ScaleIcon}>
            <span className="text-xs text-muted-foreground">the verdict for a message&apos;s total score</span>
          </CardHeader>
          <CardContent className="grid gap-2 sm:grid-cols-2">
            <Zone d="accept" range={`score < ${v(t.tag)}`} text="Delivered unchanged." />
            <Zone d="tag" range={`${v(t.tag)} ≤ score < ${v(t.quarantine)}`} text="Delivered with X-Scalemail headers." />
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
    </Page>
  )
}
