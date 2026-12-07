import { Link } from "react-router"
import { CrosshairIcon, DatabaseIcon, RssIcon, TriangleAlertIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { useFeeds } from "@/api/hooks"
import { StatusDot } from "@/components/badges"
import { RefreshButton } from "@/components/filters"
import { Page, PageHeader, StatTile } from "@/components/page"
import { EmptyState, ErrorState, LoadingRows } from "@/components/states"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { rich, slot } from "@/i18n/rich"
import { fmtDateTime, fmtInt, fmtRelative } from "@/lib/format"
import { cn } from "@/lib/utils"

export function FeedsPage() {
  const { t } = useTranslation()
  const q = useFeeds()
  const items = q.data?.items ?? []
  const failing = items.filter((f) => f.last_error).length

  return (
    <Page>
      <PageHeader
        crumbs={[{ label: t("nav.overview"), to: "/" }, { label: t("nav.feeds") }]}
        title={t("feeds.title")}
        description={t("feeds.description")}
        actions={<RefreshButton keys={[["feeds"]]} />}
      />
      {q.isPending ? (
        <LoadingRows rows={4} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !items.length ? (
        <EmptyState title={t("feeds.empty")} icon={RssIcon}>
          {rich(t("feeds.emptyText", { key: slot("k"), plainlist: slot("p"), plugins: slot("l") }), {
            k: <code className="font-mono">settings.feeds</code>,
            p: <code className="font-mono">plainlist</code>,
            l: (
              <Link to="/plugins" className="text-foreground underline underline-offset-4">
                {t("nav.plugins")}
              </Link>
            ),
          })}
        </EmptyState>
      ) : (
        <>
          <div className="grid grid-cols-2 gap-4 xl:grid-cols-4">
            <StatTile icon={RssIcon} label={t("feeds.feeds")} value={fmtInt(items.length)} />
            <StatTile
              icon={DatabaseIcon}
              label={t("feeds.indicators")}
              value={fmtInt(items.reduce((s, f) => s + f.indicators, 0))}
              sub={t("feeds.inMemory")}
            />
            <StatTile
              icon={CrosshairIcon}
              label={t("feeds.matches")}
              value={fmtInt(items.reduce((s, f) => s + (f.matches ?? 0), 0))}
              sub={t("feeds.matchesSub")}
            />
            <StatTile
              icon={TriangleAlertIcon}
              label={t("feeds.failing")}
              value={fmtInt(failing)}
              sub={failing ? t("feeds.lastFailed") : t("feeds.allRefreshed")}
              tone={failing ? "text-tone-red" : undefined}
            />
          </div>
          <Table>
            <TableHeader>
              <tr>
                <TableHead className="w-44">{t("feeds.col.feed")}</TableHead>
                <TableHead>{t("feeds.col.source")}</TableHead>
                <TableHead className="w-28 text-right">{t("feeds.col.indicators")}</TableHead>
                <TableHead className="w-44">{t("feeds.col.lastRefresh")}</TableHead>
                <TableHead>{t("feeds.col.status")}</TableHead>
                <TableHead className="w-24 text-right">{t("feeds.col.matches")}</TableHead>
              </tr>
            </TableHeader>
            <TableBody>
              {items.map((f) => (
                <TableRow key={f.name}>
                  <TableCell className="font-mono font-semibold">{f.name}</TableCell>
                  {/* Configured by the operator, not taken from mail; still text, not a link. */}
                  <TableCell className="max-w-md truncate font-mono text-xs text-muted-foreground" title={f.url}>
                    {f.url || "-"}
                  </TableCell>
                  <TableCell className="text-right tabular-nums">{fmtInt(f.indicators)}</TableCell>
                  <TableCell title={fmtDateTime(f.last_success)}>
                    {f.last_success ? fmtRelative(f.last_success) : <span className="text-tone-red">{t("common.never")}</span>}
                  </TableCell>
                  <TableCell className={cn("whitespace-normal break-words", f.last_error && "text-tone-red")}>
                    {f.last_error ? (
                      <StatusDot tone="red">{f.last_error}</StatusDot>
                    ) : f.last_success ? (
                      <StatusDot tone="green">{t("feeds.upToDate")}</StatusDot>
                    ) : (
                      <StatusDot tone="gray">{t("feeds.waiting")}</StatusDot>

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
