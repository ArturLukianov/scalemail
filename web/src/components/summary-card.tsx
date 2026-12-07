import { useMe } from "@/api/auth"
import * as React from "react"
import { Link } from "react-router"
import { keepPreviousData, useMutation, useQuery } from "@tanstack/react-query"
import {
  ArchiveIcon,
  BotIcon,
  CirclePlusIcon,
  GlobeIcon,
  ListChecksIcon,
  LoaderCircleIcon,
  MailIcon,
  NotebookTextIcon,
  TriangleAlertIcon,
} from "lucide-react"

import { api, unwrap, type Schemas, type Window } from "@/api/client"
import { LoadingBlock } from "@/components/states"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { fmtInt, fmtMs, fmtRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

type Summary = Schemas["Summary"]

const PREVIOUS: Record<Window, string> = {
  "1h": "the hour before",
  "24h": "the 24 hours before",
  "7d": "the 7 days before",
  "30d": "the 30 days before",
}

function useSummary(since: Window) {
  return useQuery({
    queryKey: ["summary", since],
    queryFn: ({ signal }) => unwrap(api.GET("/stats/summary", { params: { query: { since } }, signal })),
    placeholderData: keepPreviousData,
    refetchInterval: 30_000,
  })
}

const linkClass = "font-medium text-foreground underline decoration-border underline-offset-2 hover:decoration-foreground"

/** One digest line: an icon and a sentence of links and numbers. */
function Line({
  icon: Icon,
  tone,
  children,
}: {
  icon: React.ComponentType<{ className?: string }>
  tone?: string
  children: React.ReactNode
}) {
  return (
    <li className="flex min-w-0 items-start gap-2.5 py-1.5 text-sm leading-6 text-label">
      <Icon className={cn("mt-1 size-4 shrink-0 text-brand", tone)} />
      <span className="min-w-0 break-words">{children}</span>
    </li>
  )
}

/** Items separated by commas, in JSX so that each item keeps its link. */
function List<T>({ items, render }: { items: T[]; render: (t: T) => React.ReactNode }) {
  return (
    <>
      {items.map((t, i) => (
        <React.Fragment key={i}>
          {i > 0 && ", "}
          {render(t)}
        </React.Fragment>
      ))}
    </>
  )
}

function Change({ now, before }: { now: number; before: number }) {
  if (!before) return now ? <span>none in </span> : <span>also none in </span>
  const pct = Math.round(((now - before) / before) * 100)
  if (pct === 0) return <span>the same as in </span>
  return (
    <>
      <span className={pct > 0 ? "text-tone-amber" : "text-tone-green"}>
        {pct > 0 ? "up" : "down"} {Math.abs(pct)}%
      </span>{" "}
      from {fmtInt(before)} in{" "}
    </>
  )
}

function DigestLines({ s, win }: { s: Summary; win: Window }) {
  const q = s.by_disposition.quarantine ?? 0
  const r = s.by_disposition.reject ?? 0
  const lines: React.ReactNode[] = []
  lines.push(
    <Line key="traffic" icon={MailIcon}>
      <Link to="/messages" className={linkClass}>
        {fmtInt(s.total)} {s.total === 1 ? "message" : "messages"}
      </Link>
      , <Change now={s.total} before={s.previous_total} />
      {PREVIOUS[win]}.{" "}
      {s.total > 0 && (
        <>
          <Link to="/messages?disposition=quarantine" className={linkClass}>
            {fmtInt(q)} quarantined
          </Link>
          {", "}
          <Link to="/messages?disposition=reject" className={linkClass}>
            {fmtInt(r)} rejected
          </Link>
          .
        </>
      )}
    </Line>
  )
  if (s.plugins.length || s.feeds_failing.length) {
    lines.push(
      <Line key="health" icon={TriangleAlertIcon} tone="text-tone-red">
        Needs a look:{" "}
        <List
          items={s.plugins}
          render={(p) => (
            <Link to={`/plugins?plugin=${encodeURIComponent(p.plugin)}&since=${win}`} className={linkClass}>
              <span className="font-mono">{p.plugin}</span>{" "}
              {p.errors > 0 ? (
                <>
                  {fmtInt(p.errors)} {p.errors === 1 ? "error" : "errors"} in {fmtInt(p.runs)} runs
                </>
              ) : (
                <>
                  p95 {fmtMs(p.p95_ms)} of {fmtMs(p.timeout_ms)} timeout
                </>
              )}
            </Link>
          )}
        />
        {s.plugins.length > 0 && s.feeds_failing.length > 0 && ", "}
        <List
          items={s.feeds_failing}
          render={(f) => (
            <Link to="/feeds" className={linkClass}>
              feed <span className="font-mono">{f}</span> failing
            </Link>
          )}
        />
        .
      </Line>
    )
  }
  if (s.held > 0) {
    lines.push(
      <Line key="held" icon={ArchiveIcon} tone="text-tone-amber">
        <Link to="/quarantine" className={linkClass}>
          {fmtInt(s.held)} {s.held === 1 ? "message" : "messages"}
        </Link>{" "}
        waiting in quarantine.
      </Line>
    )
  }
  if (s.top_rules.length) {
    lines.push(
      <Line key="rules" icon={ListChecksIcon}>
        Most fired:{" "}
        <List
          items={s.top_rules}
          render={(r) => (
            <>
              <Link to={`/rules?rule=${encodeURIComponent(r.rule_id)}&since=${win}`} className={cn(linkClass, "font-mono text-[13px]")}>
                {r.rule_id}
              </Link>{" "}
              <span className="tabular-nums">
                {fmtInt(r.count)}
                {r.previous > 0 && <span className="text-muted-foreground"> (was {fmtInt(r.previous)})</span>}
              </span>
            </>
          )}
        />
        .
      </Line>
    )
  }
  if (s.new_rules.length) {
    lines.push(
      <Line key="new" icon={CirclePlusIcon}>
        New against {PREVIOUS[win]}:{" "}
        <List
          items={s.new_rules}
          render={(r) => (
            <>
              <Link to={`/messages?rule=${encodeURIComponent(r.rule_id)}`} className={cn(linkClass, "font-mono text-[13px]")}>
                {r.rule_id}
              </Link>{" "}
              <span className="tabular-nums">{fmtInt(r.count)}</span>
            </>
          )}
        />
        .
      </Line>
    )
  }
  if (s.sender_domains.length) {
    lines.push(
      <Line key="domains" icon={GlobeIcon}>
        Most quarantined or rejected senders:{" "}
        <List
          items={s.sender_domains}
          render={(d) => (
            <>
              <Link to={`/messages?q=${encodeURIComponent(`@${d.domain}`)}`} className={cn(linkClass, "font-mono text-[13px]")}>
                {d.domain}
              </Link>{" "}
              <span className="tabular-nums">{fmtInt(d.count)}</span>
            </>
          )}
        />
        .
      </Line>
    )
  }
  return <ul className="grid gap-x-10 xl:grid-cols-2">{lines.slice(0, 6)}</ul>
}

/** The written digest of the window, with optional model wording. */
export function SummaryCard({ win, className }: { win: Window; className?: string }) {
  const q = useSummary(win)
  const { can } = useMe()
  const rewrite = useMutation({
    mutationFn: () => unwrap(api.POST("/stats/summary/rewrite", { params: { query: { since: win } } })),
  })
  const s = q.data
  const text = rewrite.data
  return (
    <Card className={className}>
      <CardHeader
        title="Summary"
        icon={NotebookTextIcon}
        action={
          s?.rewrite_available && can("operate") && (
            <Button
              variant="outline"
              size="xs"
              disabled={rewrite.isPending}
              onClick={() => rewrite.mutate()}
              title="Have the configured language model write this up from the numbers above"
            >
              {rewrite.isPending ? <LoaderCircleIcon className="animate-spin" /> : <BotIcon />}
              {text ? "Write again" : "Write up"}
            </Button>
          )
        }
      />
      <CardContent className="flex flex-col gap-3">
        {q.isPending ? (
          <LoadingBlock className="h-24" />
        ) : q.isError ? (
          <p role="alert" className="text-sm text-tone-red">
            Could not load the summary: {q.error.message}
          </p>
        ) : (
          s && <DigestLines s={s} win={win} />
        )}
        {rewrite.isError && (
          <p role="alert" className="text-sm text-tone-red">
            The model did not answer: {rewrite.error.message}
          </p>
        )}
        {text && (
          <figure className="flex flex-col gap-1.5 rounded-md border-l-2 border-brand/60 bg-row px-3 py-2">
            {/* Model output: a React text node, never HTML. */}
            <blockquote className="text-sm leading-6 whitespace-pre-line">{text.text}</blockquote>
            <figcaption className="flex flex-wrap items-center gap-x-2 text-xs text-muted-foreground">
              <BotIcon className="size-3.5" />
              <span>
                Written by the model <span className="font-mono">{text.model}</span> from the numbers above,{" "}
                {fmtRelative(text.generated_at)}
              </span>
              {s && text.hash !== s.hash && <span className="text-tone-amber">the numbers have changed since</span>}
            </figcaption>
          </figure>
        )}
      </CardContent>
    </Card>
  )
}
