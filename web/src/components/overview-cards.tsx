import { Link } from "react-router"
import { ArrowRightIcon, MegaphoneIcon, RssIcon, TriangleAlertIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import type { Window } from "@/api/client"
import { PROBLEMS_WINDOW, useCampaigns, useProblems } from "@/api/hooks"
import { TechniqueChip } from "@/components/techniques"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { describeCampaign } from "@/lib/campaign-text"
import { checkKey, FAMILY_ICON, familyLabel, postureText } from "@/lib/posture"
import { fmtInt, fmtMs, fmtRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

const rowClass = "flex min-w-0 items-center gap-2.5 rounded-md px-2 py-1.5 text-sm hover:bg-row-hover"

/**
 * Plugins, feeds and domain posture checks that need a look. Rendered only when there is at least
 * one problem. Error texts come from plugins and remote servers: shown as
 * text, never as markup.
 */
export function ProblemsCard() {
  const { t } = useTranslation()
  const q = useProblems()
  const plugins = q.data?.plugins ?? []
  const feeds = q.data?.feeds ?? []
  const posture = q.data?.posture ?? []
  if (!plugins.length && !feeds.length && !posture.length) return null
  return (
    <Card className="border-tone-red/40 bg-tone-red-bg/30">
      <CardHeader title={t("overview.problems")} icon={TriangleAlertIcon} count={plugins.length + feeds.length + posture.length} className="[&_svg]:text-tone-red" />
      <CardContent>
        <ul className="flex flex-col">
          {plugins.map((p) => (
            <li key={`p-${p.plugin}`}>
              <Link to={`/plugins?plugin=${encodeURIComponent(p.plugin)}&since=${PROBLEMS_WINDOW}`} className={rowClass}>
                <TriangleAlertIcon className="size-4 shrink-0 text-tone-red" />
                <span className="shrink-0 font-mono font-semibold">{p.plugin}</span>
                <span className="shrink-0 text-tone-red tabular-nums">
                  {[
                    p.unhealthy && t("overview.healthFailing"),
                    p.errors > 0 && t("overview.runsFailed", { errors: p.errors, runs: p.runs }),
                    p.slow && t("overview.slow", { p95: fmtMs(p.p95_ms), timeout: fmtMs(p.timeout_ms) }),
                  ]
                    .filter(Boolean)
                    .join(", ")}
                </span>
                {p.last_error && (
                  <span className="min-w-0 truncate font-mono text-xs text-label" title={p.last_error}>
                    {p.last_error}
                  </span>
                )}
                {p.last_seen && (
                  <span className="ml-auto shrink-0 text-xs text-muted-foreground">{fmtRelative(p.last_seen)}</span>
                )}
              </Link>
            </li>
          ))}
          {feeds.map((f) => (
            <li key={`f-${f.name}`}>
              <Link to="/feeds" className={rowClass}>
                <RssIcon className="size-4 shrink-0 text-tone-red" />
                <span className="shrink-0 font-mono font-semibold">{f.name}</span>
                <span className="shrink-0 text-tone-red">{t("overview.feedFailing")}</span>
                <span className="min-w-0 truncate font-mono text-xs text-label" title={f.last_error}>
                  {f.last_error}
                </span>
                <span className="ml-auto shrink-0 text-xs text-muted-foreground">
                  {f.last_success ? t("overview.lastLoaded", { time: fmtRelative(f.last_success) }) : t("overview.neverLoaded")}
                </span>
              </Link>
            </li>
          ))}
          {posture.map((p) => {
            const Icon = FAMILY_ICON[p.family] ?? TriangleAlertIcon
            const key = checkKey(p)
            const text = postureText("result", p.code, p.params)
            return (
              <li key={`s-${p.domain}-${key}`}>
                <Link
                  to={`/policy/posture?check=${encodeURIComponent(key)}&domain=${encodeURIComponent(p.domain)}`}
                  className={rowClass}
                >
                  <Icon className={cn("size-4 shrink-0", p.status === "fail" ? "text-tone-red" : "text-tone-amber")} />
                  <span className="shrink-0 font-mono font-semibold">{p.domain}</span>
                  <span className="shrink-0 font-medium">{familyLabel(p.family)}</span>
                  <span className={cn("min-w-0 truncate", p.status === "fail" ? "text-tone-red" : "text-tone-amber")} title={text}>
                    {text}
                  </span>
                  <span className="ml-auto shrink-0 text-xs text-muted-foreground">{fmtRelative(p.since)}</span>
                </Link>
              </li>
            )
          })}
        </ul>
      </CardContent>
    </Card>
  )
}

/** Up to three campaigns of the window, most urgent first; nothing when there are none. */
export function TopCampaignsCard({ win }: { win: Window }) {
  const { t } = useTranslation()
  const q = useCampaigns(win)
  const items = (q.data?.items ?? []).slice(0, 3)
  if (!items.length) return null
  return (
    <Card>
      <CardHeader
        title={t("campaigns.topTitle")}
        icon={MegaphoneIcon}
        count={q.data?.items.length}
        action={
          <Link to={`/campaigns?since=${win}`} className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
            {t("campaigns.all")} <ArrowRightIcon className="size-3" />
          </Link>
        }
      />
      <CardContent>
        <ul className="flex flex-col">
          {items.map((c) => (
            <li key={c.id}>
              <Link to={`/campaigns?campaign=${encodeURIComponent(c.id)}&since=${win}`} className={cn(rowClass, "py-2")}>
                <span
                  className={cn(
                    "w-12 shrink-0 rounded px-1.5 text-center text-xs font-semibold tabular-nums",
                    c.got_through ? "bg-tone-red-bg text-tone-red" : "bg-head text-label"
                  )}
                  title={t("campaigns.topGot", { got: c.got_through, messages: c.messages })}
                >
                  {fmtInt(c.got_through)}/{fmtInt(c.messages)}
                </span>
                <span className="min-w-0 flex-1 truncate">{describeCampaign(c, t)}</span>

                <span className="hidden shrink-0 gap-1 lg:flex">
                  {c.techniques.slice(0, 3).map((t) => (
                    <TechniqueChip key={t} value={t} />
                  ))}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  )
}
