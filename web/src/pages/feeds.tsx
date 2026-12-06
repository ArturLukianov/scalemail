import { Link } from "react-router"
import { CrosshairIcon, DatabaseIcon, RssIcon, TriangleAlertIcon } from "lucide-react"

import { useFeeds } from "@/api/hooks"
import { StatusDot } from "@/components/badges"
import { RefreshButton } from "@/components/filters"
import { Page, PageHeader, StatTile } from "@/components/page"
import { EmptyState, ErrorState, LoadingRows } from "@/components/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { fmtDateTime, fmtInt, fmtRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

export function FeedsPage() {
  const q = useFeeds()
  const items = q.data?.items ?? []
  const failing = items.filter((f) => f.last_error).length

  return (
    <Page>
      <PageHeader
        crumbs={[{ label: "Overview", to: "/" }, { label: "Feeds" }]}
        title="Feeds"
        description="Threat indicator lists the ioc plugin keeps locally and matches URLs, domains and hashes against."
        actions={<RefreshButton keys={[["feeds"]]} />}
      />
      {q.isPending ? (
        <LoadingRows rows={4} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !items.length ? (
        <EmptyState title="No indicator feeds" icon={RssIcon}>
          The ioc plugin is not enabled, or it has no feeds configured. Feeds are listed under the ioc plugin&apos;s{" "}
          <code className="font-mono">settings.feeds</code> in the gateway&apos;s configuration file (for example a
          local <code className="font-mono">plainlist</code> file, or openphish and urlhaus). See the{" "}
          <Link to="/plugins" className="text-foreground underline underline-offset-4">
            Plugins
          </Link>{" "}
          page for what is loaded.
        </EmptyState>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
            <StatTile icon={RssIcon} label="Feeds" value={fmtInt(items.length)} />
            <StatTile
              icon={DatabaseIcon}
              label="Indicators"
              value={fmtInt(items.reduce((s, f) => s + f.indicators, 0))}
              sub="loaded in memory"
            />
            <StatTile
              icon={CrosshairIcon}
              label="Matches"
              value={fmtInt(items.reduce((s, f) => s + (f.matches ?? 0), 0))}
              sub="findings caused, all time"
            />
            <StatTile
              icon={TriangleAlertIcon}
              label="Failing"
              value={fmtInt(failing)}
              sub={failing ? "last refresh failed" : "all refreshed"}
              tone={failing ? "text-tone-red" : undefined}
            />
          </div>
          <Table>
            <TableHeader>
              <tr>
                <TableHead className="w-44">Feed</TableHead>
                <TableHead>Source</TableHead>
                <TableHead className="w-28 text-right">Indicators</TableHead>
                <TableHead className="w-44">Last refresh</TableHead>
                <TableHead>Status</TableHead>
                <TableHead className="w-24 text-right">Matches</TableHead>
              </tr>
            </TableHeader>
            <TableBody>
              {items.map((f) => (
                <TableRow key={f.name}>
                  <TableCell className="font-mono font-semibold">{f.name}</TableCell>
                  {/* Configured by the operator, not taken from mail; still text, not a link. */}
                  <TableCell className="max-w-md truncate font-mono text-xs text-muted-foreground" title={f.url}>
                    {f.url || "—"}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{fmtInt(f.indicators)}</TableCell>
                  <TableCell title={fmtDateTime(f.last_success)}>
                    {f.last_success ? fmtRelative(f.last_success) : <span className="text-tone-red">never</span>}
                  </TableCell>
                  <TableCell className={cn("whitespace-normal break-words", f.last_error && "text-tone-red")}>
                    {f.last_error ? (
                      <StatusDot tone="red">{f.last_error}</StatusDot>
                    ) : f.last_success ? (
                      <StatusDot tone="green">up to date</StatusDot>
                    ) : (
                      <StatusDot tone="gray">waiting for first refresh</StatusDot>
                    )}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{fmtInt(f.matches ?? 0)}</TableCell>
                </TableRow>
              ))}
            </TableBody>
          </Table>
        </>
      )}
    </Page>
  )
}
