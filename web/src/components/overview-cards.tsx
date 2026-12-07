import { Link } from "react-router"
import { ArrowRightIcon, MegaphoneIcon, RssIcon, TriangleAlertIcon } from "lucide-react"

import type { Window } from "@/api/client"
import { PROBLEMS_WINDOW, useCampaigns, useProblems } from "@/api/hooks"
import { TechniqueChip } from "@/components/techniques"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { fmtInt, fmtMs, fmtRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

const rowClass = "flex min-w-0 items-center gap-2.5 rounded-md px-2 py-1.5 text-sm hover:bg-row-hover"

/**
 * Plugins and feeds that need a look. Rendered only when there is at least
 * one problem. Error texts come from plugins and remote servers: shown as
 * text, never as markup.
 */
export function ProblemsCard() {
  const q = useProblems()
  const plugins = q.data?.plugins ?? []
  const feeds = q.data?.feeds ?? []
  if (!plugins.length && !feeds.length) return null
  return (
    <Card className="border-tone-red/40 bg-tone-red-bg/30">
      <CardHeader title="Problems" icon={TriangleAlertIcon} count={plugins.length + feeds.length} className="[&_svg]:text-tone-red" />
      <CardContent>
        <ul className="flex flex-col">
          {plugins.map((p) => (
            <li key={`p-${p.plugin}`}>
              <Link to={`/plugins?plugin=${encodeURIComponent(p.plugin)}&since=${PROBLEMS_WINDOW}`} className={rowClass}>
                <TriangleAlertIcon className="size-4 shrink-0 text-tone-red" />
                <span className="shrink-0 font-mono font-semibold">{p.plugin}</span>
                <span className="shrink-0 text-tone-red tabular-nums">
                  {p.unhealthy && "health check failing"}
                  {p.unhealthy && (p.errors > 0 || p.slow) && ", "}
                  {p.errors > 0 && `${fmtInt(p.errors)} of ${fmtInt(p.runs)} runs failed`}
                  {p.errors > 0 && p.slow && ", "}
                  {p.slow && `p95 ${fmtMs(p.p95_ms)} of ${fmtMs(p.timeout_ms)}`}
                </span>
                {p.last_error && <span className="min-w-0 truncate font-mono text-xs text-label">{p.last_error}</span>}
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
                <span className="shrink-0 text-tone-red">feed failing</span>
                <span className="min-w-0 truncate font-mono text-xs text-label">{f.last_error}</span>
                <span className="ml-auto shrink-0 text-xs text-muted-foreground">
                  {f.last_success ? `since ${fmtRelative(f.last_success)}` : "never loaded"}
                </span>
              </Link>
            </li>
          ))}
        </ul>
      </CardContent>
    </Card>
  )
}

/** Up to three campaigns of the window, most urgent first; nothing when there are none. */
export function TopCampaignsCard({ win }: { win: Window }) {
  const q = useCampaigns(win)
  const items = (q.data?.items ?? []).slice(0, 3)
  if (!items.length) return null
  return (
    <Card>
      <CardHeader
        title="Top campaigns"
        icon={MegaphoneIcon}
        count={q.data?.items.length}
        action={
          <Link to={`/campaigns?since=${win}`} className="inline-flex items-center gap-1 text-xs text-muted-foreground hover:text-foreground">
            All campaigns <ArrowRightIcon className="size-3" />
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
                  title={`${c.got_through} of ${c.messages} got through`}
                >
                  {fmtInt(c.got_through)}/{fmtInt(c.messages)}
                </span>
                <span className="min-w-0 flex-1 truncate">{c.description}</span>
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
