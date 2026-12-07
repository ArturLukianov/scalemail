import * as React from "react"
import { Link, useNavigate } from "react-router"
import { ArrowDownIcon, ArrowRightIcon, ArrowUpIcon, BookOpenIcon, ChevronsUpDownIcon, InboxIcon, ListChecksIcon } from "lucide-react"

import { SEVERITIES, type Rule, type Window } from "@/api/client"
import { useMessages, useRules } from "@/api/hooks"
import { DispositionBadge, SeverityBadge, StateBadge } from "@/components/badges"
import {
  FacetMenu,
  FilterBar,
  RefreshButton,
  ResetFilters,
  SearchInput,
} from "@/components/filters"
import { useOpenItem, useParam } from "@/hooks/use-param"
import { Page, PageHeader, SidePanel, StatTile } from "@/components/page"
import { EmptyState, ErrorState, LoadingBlock, LoadingRows } from "@/components/states"
import { buttonVariants } from "@/components/ui/button"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { WindowPicker } from "@/components/window-picker"
import { useHotkeys } from "@/hooks/use-hotkeys"
import { useWindow } from "@/hooks/use-window"
import { fmtDateTime, fmtInt, fmtRelative, parseAddress } from "@/lib/format"
import { cn } from "@/lib/utils"

const FILTER_KEYS = ["q", "plugin", "severity", "fired"] as const

const SORTS = {
  rule: (a: Rule, b: Rule) => a.id.localeCompare(b.id),
  plugin: (a: Rule, b: Rule) => a.plugin.localeCompare(b.plugin),
  severity: (a: Rule, b: Rule) =>
    SEVERITIES.indexOf(a.default_severity as never) - SEVERITIES.indexOf(b.default_severity as never),
  fired: (a: Rule, b: Rule) => a.count - b.count,
  seen: (a: Rule, b: Rule) => (a.last_seen ?? "").localeCompare(b.last_seen ?? ""),
}
type SortKey = keyof typeof SORTS

function SortHead({
  k,
  sort,
  dir,
  onSort,
  className,
  children,
}: {
  k: SortKey
  sort: SortKey
  dir: number
  onSort: (k: SortKey) => void
  className?: string
  children: React.ReactNode
}) {
  const on = sort === k
  const Icon = on ? (dir === 1 ? ArrowUpIcon : ArrowDownIcon) : ChevronsUpDownIcon
  return (
    <TableHead className={className} aria-sort={on ? (dir === 1 ? "ascending" : "descending") : undefined}>
      <button
        type="button"
        onClick={() => onSort(k)}
        className={cn("inline-flex items-center gap-1 hover:text-foreground", on && "text-foreground")}
      >
        {children}
        <Icon className={cn("size-3", !on && "opacity-40")} />
      </button>
    </TableHead>
  )
}

const WINDOW_TEXT: Record<Window, string> = { "1h": "last hour", "24h": "last 24 h", "7d": "last 7 days", "30d": "last 30 days" }

function RulePanel({ rule, win }: { rule: Rule; win: Window }) {
  const navigate = useNavigate()
  const q = useMessages({ rule: rule.id })
  const recent = q.data?.pages[0]?.items.slice(0, 12) ?? []
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge value={rule.default_severity} />
          <span className="text-sm text-muted-foreground">
            from plugin <span className="font-mono text-foreground">{rule.plugin}</span>
          </span>
        </div>
        <h2 className="font-mono text-xl font-semibold break-all">{rule.id}</h2>
      </div>
      <Card>
        <CardHeader title="What it means" icon={BookOpenIcon} />
        <CardContent className="flex flex-col gap-2">
          <p className="text-base leading-relaxed">
            {rule.description || <span className="text-muted-foreground">The plugin gives no description for this rule.</span>}
          </p>
        </CardContent>
      </Card>
      <div className="grid grid-cols-2 gap-4">
        <StatTile icon={ListChecksIcon} label="Fired" value={fmtInt(rule.count)} sub={WINDOW_TEXT[win]} />
        <StatTile
          icon={InboxIcon}
          label="Last seen"
          value={<span className="text-2xl">{rule.last_seen ? fmtRelative(rule.last_seen) : "never"}</span>}
          sub={rule.last_seen ? fmtDateTime(rule.last_seen) : "in the stored history"}
        />
      </div>
      <Card>
        <CardHeader
          title="Recent messages"
          icon={InboxIcon}
          action={
            <Link
              to={`/messages?rule=${encodeURIComponent(rule.id)}`}
              className={buttonVariants({ variant: "outline", size: "xs" })}
            >
              All messages <ArrowRightIcon />
            </Link>
          }
        />
        <CardContent>
          {q.isPending ? (
            <LoadingBlock className="h-40" />
          ) : q.isError ? (
            <ErrorState error={q.error} onRetry={() => void q.refetch()} />
          ) : !recent.length ? (
            <EmptyState title="No messages" className="py-8">
              This rule has not fired on any stored message.
            </EmptyState>
          ) : (
            <ul className="flex flex-col divide-y overflow-hidden rounded-lg border bg-row">
              {recent.map((m) => {
                const from = parseAddress(m.header_from)
                return (
                  <li key={m.id}>
                    <button
                      type="button"
                      onClick={() =>
                        navigate(`/messages?rule=${encodeURIComponent(rule.id)}&id=${encodeURIComponent(m.id)}`)
                      }
                      className="grid w-full grid-cols-[1fr_auto] items-center gap-x-3 gap-y-0.5 px-3 py-2 text-left hover:bg-row-hover"
                    >
                      <span className="truncate text-sm">
                        {m.subject || <span className="text-muted-foreground italic">(no subject)</span>}
                      </span>
                      <span className="flex items-center gap-1 justify-self-end">
                        <span className="mr-1 font-mono text-xs tabular-nums">{m.score}</span>
                        <DispositionBadge value={m.disposition} />
                        <StateBadge value={m.state} />
                      </span>
                      <span className="truncate font-mono text-[11px] text-muted-foreground">
                        {from.address || m.mail_from || "<>"}
                      </span>
                      <span className="justify-self-end text-[11px] text-muted-foreground">{fmtRelative(m.received_at)}</span>
                    </button>
                  </li>
                )
              })}
            </ul>
          )}
        </CardContent>
      </Card>
    </div>
  )
}

export function RulesPage() {
  const [win, setWin] = useWindow()
  const q = useRules(win)
  const [params, set] = useParam()
  const { openId, open } = useOpenItem("rule")
  const [cursor, setCursor] = React.useState(-1)
  const text = params.get("q") ?? ""
  const sortParam = params.get("sort") ?? "-fired"
  const dir = sortParam.startsWith("-") ? -1 : 1
  const sortKey = sortParam.replace(/^-/, "")
  const sort: SortKey = sortKey in SORTS ? (sortKey as SortKey) : "fired"
  const sortBy = (k: SortKey) =>
    set({ sort: sort === k ? (dir === 1 ? `-${k}` : k) : k === "rule" || k === "plugin" ? k : `-${k}` })
  const plugin = params.get("plugin") ?? undefined
  const severity = params.get("severity") ?? undefined
  const fired = params.get("fired") ?? undefined
  const active = FILTER_KEYS.filter((k) => params.get(k)).length
  const reset = () => set(Object.fromEntries(FILTER_KEYS.map((k) => [k, undefined])))
  const commitQ = React.useCallback((v: string) => set({ q: v.trim() || undefined }), [set])

  const all = React.useMemo(() => q.data?.items ?? [], [q.data])
  const plugins = [...new Set(all.map((r) => r.plugin))].sort()

  const rows = React.useMemo(() => {
    const t = text.trim().toLowerCase()
    return all
      .filter((r) => !plugin || r.plugin === plugin)
      .filter((r) => !severity || r.default_severity === severity)
      .filter((r) => !fired || (fired === "yes" ? r.count > 0 : r.count === 0))
      .filter(
        (r) =>
          !t ||
          r.id.toLowerCase().includes(t) ||
          r.plugin.toLowerCase().includes(t) ||
          (r.description ?? "").toLowerCase().includes(t)
      )
      .sort((a, b) => dir * SORTS[sort](a, b) || a.id.localeCompare(b.id))
  }, [all, text, plugin, severity, fired, sort, dir])

  const openRule = openId ? all.find((r) => r.id === openId) : undefined
  const openIdx = openId ? rows.findIndex((r) => r.id === openId) : -1
  const cur = openId ? openIdx : cursor
  const move = (d: number) => {
    if (!rows.length) return
    const n = Math.max(0, Math.min(rows.length - 1, cur + d))
    if (openId) open(rows[n].id)
    else setCursor(n)
    document.getElementById(`rule-${rows[n].plugin}-${rows[n].id}`)?.scrollIntoView({ block: "nearest" })
  }
  useHotkeys({
    j: () => move(1),
    k: () => move(-1),
    Enter: () => rows[cur] && open(rows[cur].id),
  })

  return (
    <Page
      aside={
        openId && (
          <SidePanel label="Rule" title="Rule details" onClose={() => open(undefined)}>
            {openRule ? (
              <RulePanel rule={openRule} win={win} />
            ) : q.isPending ? (
              <LoadingBlock />
            ) : (
              <EmptyState title="Unknown rule">No loaded plugin declares a rule with this ID.</EmptyState>
            )}
          </SidePanel>
        )
      }
    >
      <PageHeader
        crumbs={[{ label: "Overview", to: "/" }, { label: "Rules" }]}
        title="Rules"
        description="Checks defined by the loaded plugins and how often each fired."
        actions={<WindowPicker value={win} onChange={setWin} />}
      />
      <FilterBar
        end={
          <>
            {!!all.length && (
              <span className="text-sm whitespace-nowrap text-muted-foreground">
                {rows.length === all.length ? `${fmtInt(all.length)} rules` : `${fmtInt(rows.length)} of ${fmtInt(all.length)}`}
              </span>
            )}
            <RefreshButton keys={[["rules"]]} />
          </>
        }
        search={<SearchInput value={text} onCommit={commitQ} placeholder="Search ID, plugin or description" label="Filter rules" />}
      >
        <FacetMenu
          label="Plugin"
          value={plugin}
          onChange={(v) => set({ plugin: v })}
          options={plugins.map((p) => ({ value: p, label: <span className="font-mono">{p}</span> }))}
        />
        <FacetMenu
          label="Severity"
          value={severity}
          onChange={(v) => set({ severity: v })}
          options={[...SEVERITIES].reverse().map((s) => ({ value: s, label: <SeverityBadge value={s} className="h-5" /> }))}
        />
        <FacetMenu
          label="Fired"
          value={fired}
          onChange={(v) => set({ fired: v })}
          options={[
            { value: "yes", label: "fired in window" },
            { value: "no", label: "did not fire" },
          ]}
        />
        <ResetFilters count={active} onReset={reset} />
      </FilterBar>
      {q.isPending ? (
        <LoadingRows rows={12} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !rows.length ? (
        <EmptyState title={all.length ? "No rule matches" : "No rules"} icon={ListChecksIcon}>
          {all.length
            ? "No rule matches these filters."
            : "The loaded plugins declare no rules. Rules appear here once plugins that report findings are enabled in the gateway's configuration."}
        </EmptyState>
      ) : (
        <>
          <Table>
            <TableHeader>
              <tr>
                <SortHead k="rule" sort={sort} dir={dir} onSort={sortBy}>Rule</SortHead>
                {!openId && <SortHead k="plugin" sort={sort} dir={dir} onSort={sortBy} className="w-28">Plugin</SortHead>}
                <SortHead k="severity" sort={sort} dir={dir} onSort={sortBy} className="w-28">Severity</SortHead>
                <SortHead k="fired" sort={sort} dir={dir} onSort={sortBy} className="w-24 [&>button]:float-right">Fired</SortHead>
                {!openId && <SortHead k="seen" sort={sort} dir={dir} onSort={sortBy} className="w-32">Last seen</SortHead>}
              </tr>
            </TableHeader>
            <TableBody>
            {rows.map((r, i) => {
              const isOpen = r.id === openId
              return (
                <TableRow
                  key={`${r.plugin}/${r.id}`}
                  id={`rule-${r.plugin}-${r.id}`}
                  className={cn(
                    "cursor-pointer",
                    cur === i && "[&>td:first-child]:shadow-[inset_3px_0_0_var(--active)]",
                    isOpen && "[&>td]:bg-active/[0.07]"
                  )}
                  data-state={cur === i || isOpen ? "selected" : undefined}
                  onClick={() => open(r.id)}
                >
                  <TableCell className="py-2.5">
                    <div className={cn("font-mono text-[13px] font-semibold", r.count === 0 && "text-muted-foreground")}>
                      {r.id}
                    </div>
                    <div className="mt-0.5 text-sm text-label">
                      {r.description || <span className="text-muted-foreground">Not declared by a loaded plugin</span>}
                    </div>
                  </TableCell>
                  {!openId && <TableCell className="font-mono text-xs">{r.plugin}</TableCell>}
                  <TableCell>
                    <SeverityBadge value={r.default_severity} />
                  </TableCell>
                  <TableCell className={cn("text-right tabular-nums", r.count === 0 && "text-muted-foreground")}>
                    {fmtInt(r.count)}
                  </TableCell>
                  {!openId && (
                    <TableCell className="text-sm text-muted-foreground" title={fmtDateTime(r.last_seen)}>
                      {r.last_seen ? fmtRelative(r.last_seen) : "-"}
                    </TableCell>
                  )}
                </TableRow>
              )
            })}
            </TableBody>
          </Table>
        </>
      )}
    </Page>
  )
}
