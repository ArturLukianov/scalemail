import * as React from "react"
import { Link, useNavigate } from "react-router"
import { ArrowRightIcon, BookOpenIcon, InboxIcon, ListChecksIcon } from "lucide-react"

import { SEVERITIES, type Rule, type Window } from "@/api/client"
import { useMessages, useRules } from "@/api/hooks"
import { Chip, DispositionBadge, SeverityBadge, StateBadge } from "@/components/badges"
import {
  FacetMenu,
  FilterBar,
  RefreshButton,
  ResetFilters,
  SearchInput,
} from "@/components/filters"
import { useOpenItem, useParam } from "@/hooks/use-param"
import { Callout, Page, PageHeader, SidePanel, StatTile } from "@/components/page"
import { EmptyState, ErrorState, LoadingBlock, LoadingRows } from "@/components/states"
import { buttonVariants } from "@/components/ui/button"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { WindowPicker } from "@/components/window-picker"
import { useHotkeys } from "@/hooks/use-hotkeys"
import { useWindow } from "@/hooks/use-window"
import { fmtDateTime, fmtInt, fmtRelative, parseAddress } from "@/lib/format"
import { cn } from "@/lib/utils"

/** The rule family is the ID prefix: AUTH, HEUR, IOC, LLM, EXTRACT ... */
function familyOf(id: string): string {
  return id.split("-")[0] || id
}

const FAMILY_TEXT: Record<string, string> = {
  AUTH: "Sender authentication: SPF, DKIM and DMARC results.",
  HEUR: "Heuristics on the message itself: spoofed names, look-alike domains, risky attachments.",
  IOC: "Indicators of compromise: URLs, domains and hashes found in threat feeds.",
  LLM: "The language model's reading of the text, capped by the plugin's max score.",
  EXTRACT: "Problems found while taking the message apart: type mismatches, archives, encodings.",
}

const FILTER_KEYS = ["q", "family", "plugin", "severity", "fired"] as const

const WINDOW_TEXT: Record<Window, string> = { "1h": "last hour", "24h": "last 24 h", "7d": "last 7 days", "30d": "last 30 days" }

function RulePanel({ rule, win }: { rule: Rule; win: Window }) {
  const navigate = useNavigate()
  const q = useMessages({ rule: rule.id })
  const recent = q.data?.pages[0]?.items.slice(0, 12) ?? []
  const family = familyOf(rule.id)
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <Chip tone="gray" className="font-mono">
            {family}
          </Chip>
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
          {FAMILY_TEXT[family] && <p className="text-sm text-muted-foreground">{FAMILY_TEXT[family]}</p>}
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
  const family = params.get("family") ?? undefined
  const plugin = params.get("plugin") ?? undefined
  const severity = params.get("severity") ?? undefined
  const fired = params.get("fired") ?? undefined
  const active = FILTER_KEYS.filter((k) => params.get(k)).length
  const reset = () => set(Object.fromEntries(FILTER_KEYS.map((k) => [k, undefined])))
  const commitQ = React.useCallback((v: string) => set({ q: v.trim() || undefined }), [set])

  const all = React.useMemo(() => q.data?.items ?? [], [q.data])
  const families = [...new Set(all.map((r) => familyOf(r.id)))].sort()
  const plugins = [...new Set(all.map((r) => r.plugin))].sort()

  const rows = React.useMemo(() => {
    const t = text.trim().toLowerCase()
    return all
      .filter((r) => !family || familyOf(r.id) === family)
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
      .sort((a, b) => familyOf(a.id).localeCompare(familyOf(b.id)) || b.count - a.count || a.id.localeCompare(b.id))
  }, [all, text, family, plugin, severity, fired])

  const groups = React.useMemo(() => {
    const g = new Map<string, Rule[]>()
    for (const r of rows) g.set(familyOf(r.id), [...(g.get(familyOf(r.id)) ?? []), r])
    return [...g.entries()]
  }, [rows])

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
        description="The catalogue of checks the loaded plugins can report, with how often each fired."
        actions={<WindowPicker value={win} onChange={setWin} />}
      />
      <Callout>
        <strong className="font-medium text-foreground">This is a catalogue, not an editor.</strong> Each rule is
        defined in the code of the plugin named next to it; when it matches, the plugin reports a finding with the
        rule&apos;s severity and a score, and the scores of all findings add up to the message&apos;s total. The
        thresholds that turn the total into a verdict, and each plugin&apos;s settings, are on the{" "}
        <Link to="/policy" className="font-medium text-foreground underline underline-offset-4">
          Policy
        </Link>{" "}
        page (read-only, set in the gateway&apos;s configuration file).
      </Callout>
      <FilterBar
        end={<RefreshButton keys={[["rules"]]} />}
        search={<SearchInput value={text} onCommit={commitQ} placeholder="Search ID, plugin or description" label="Filter rules" />}
      >

        <FacetMenu
          label="Family"
          value={family}
          onChange={(v) => set({ family: v })}
          options={families.map((f) => ({ value: f, label: <span className="font-mono">{f}</span> }))}
        />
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
        <div className="flex flex-col gap-6">
          {groups.map(([fam, list]) => {
            const hits = list.reduce((s, r) => s + r.count, 0)
            return (
              <section key={fam} className="flex flex-col gap-2">
                <div className="flex flex-wrap items-baseline gap-x-3 gap-y-1">
                  <h2 className="font-mono text-base font-semibold">{fam}</h2>
                  <span className="text-sm text-muted-foreground">
                    {list.length} rule{list.length === 1 ? "" : "s"} · {fmtInt(hits)} hit{hits === 1 ? "" : "s"}
                  </span>
                  {FAMILY_TEXT[fam] && <span className="text-sm text-muted-foreground">— {FAMILY_TEXT[fam]}</span>}
                </div>
                <Table>
                  <TableHeader>
                    <tr>
                      <TableHead>Rule and what it means</TableHead>
                      {!openId && <TableHead className="w-28">Plugin</TableHead>}
                      <TableHead className="w-28">Severity</TableHead>
                      <TableHead className="w-20 text-right">Fired</TableHead>
                      {!openId && <TableHead className="w-32">Last seen</TableHead>}
                    </tr>
                  </TableHeader>
                  <TableBody>
                    {list.map((r) => {
                      const i = rows.indexOf(r)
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
                              {r.description || <span className="text-muted-foreground italic">no description</span>}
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
                              {r.last_seen ? fmtRelative(r.last_seen) : "—"}
                            </TableCell>
                          )}
                        </TableRow>
                      )
                    })}
                  </TableBody>
                </Table>
              </section>
            )
          })}
        </div>
      )}
    </Page>
  )
}
