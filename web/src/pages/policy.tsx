import { GlobeIcon, ScaleIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import type { Disposition } from "@/api/client"
import { usePolicy } from "@/api/hooks"
import { Chip, DispositionBadge } from "@/components/badges"
import { Page, PageHeader } from "@/components/page"
import { ErrorState, LoadingBlock } from "@/components/states"
import { Card, CardContent, CardHeader } from "@/components/ui/card"

function Zone({ d, range, text }: { d: Disposition; range: string; text: string }) {
  return (
    <div className="flex items-start gap-3 rounded-md border bg-row px-3 py-2.5">
      <DispositionBadge value={d} className="min-w-24 justify-center" />
      <div className="min-w-0">
        <div className="font-mono text-sm">{range}</div>
        <div className="text-xs text-muted-foreground">{text}</div>
      </div>
    </div>
  )
}

export function PolicyPage() {
  const { t } = useTranslation()
  const q = usePolicy()
  const header = (
    <PageHeader
      crumbs={[{ label: t("nav.overview"), to: "/" }, { label: t("nav.verdicts") }]}
      title={t("policy.title")}
      description={t("policy.description")}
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
  const th = p.thresholds
  const v = (n?: number) => (n === undefined ? "?" : String(n))
  return (
    <Page>
      {header}
      <div className="grid gap-6 lg:grid-cols-[3fr_2fr]">
        <Card>
          <CardHeader title={t("policy.thresholds")} icon={ScaleIcon}>
            <span className="text-xs text-muted-foreground">{t("policy.thresholdsSub")}</span>
          </CardHeader>
          <CardContent className="grid gap-2 sm:grid-cols-2">
            <Zone d="accept" range={t("policy.below", { max: v(th.tag) })} text={t("policy.acceptText")} />
            <Zone d="tag" range={t("policy.between", { min: v(th.tag), max: v(th.quarantine) })} text={t("policy.tagText")} />
            <Zone
              d="quarantine"
              range={t("policy.between", { min: v(th.quarantine), max: v(th.reject) })}
              text={t("policy.quarantineText")}
            />
            <Zone d="reject" range={t("policy.atLeast", { min: v(th.reject) })} text={t("policy.rejectText")} />
          </CardContent>
        </Card>
        <Card>
          <CardHeader title={t("policy.localDomains")} icon={GlobeIcon} count={p.local_domains?.length ?? 0}>
            <span className="text-xs text-muted-foreground">{t("policy.localDomainsSub")}</span>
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
              <span className="text-sm text-muted-foreground">{t("policy.noLocalDomains")}</span>
            )}
          </CardContent>
        </Card>
      </div>
    </Page>
  )
}
