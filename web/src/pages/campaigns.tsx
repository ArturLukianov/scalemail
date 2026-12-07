import * as React from "react"
import { Link } from "react-router"
import type { TFunction } from "i18next"
import { useTranslation } from "react-i18next"
import {
  ArrowDownIcon,
  ArrowUpIcon,
  ChevronsUpDownIcon,
  GlobeIcon,
  InboxIcon,
  ListChecksIcon,
  MailWarningIcon,
  MegaphoneIcon,
  TextQuoteIcon,
  UserRoundIcon,
} from "lucide-react"

import type { Campaign, CampaignDetail, Technique, Window } from "@/api/client"
import { useCampaign, useCampaigns } from "@/api/hooks"
import { Chip, DispositionBadge, StateBadge } from "@/components/badges"
import { BlockSender } from "@/components/blocklist"
import { DefangedDomain } from "@/components/defanged"
import { FacetMenu, FilterBar, RefreshButton, ResetFilters, SearchInput } from "@/components/filters"
import { Page, PageHeader, SidePanel } from "@/components/page"
import { EmptyState, ErrorState, LoadingBlock, LoadingRows } from "@/components/states"
import { TechniqueChip } from "@/components/techniques"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { WindowPicker } from "@/components/window-picker"
import { useOpenItem, useParam } from "@/hooks/use-param"
import { useWindow } from "@/hooks/use-window"
import { rich, slot } from "@/i18n/rich"
import { describeCampaign } from "@/lib/campaign-text"
import { fmtDateTime, fmtInt, fmtRelative, parseAddress } from "@/lib/format"
import { TECHNIQUE_ORDER } from "@/lib/techniques"
import { cn } from "@/lib/utils"

const FILTER_KEYS = ["q", "technique", "got"] as const

type Row = Campaign & { rank: number; text: string }

const SORTS = {
  risk: (a: Row, b: Row) => a.rank - b.rank,
  messages: (a: Row, b: Row) => a.messages - b.messages,
  got: (a: Row, b: Row) => a.got_through - b.got_through,
  blocked: (a: Row, b: Row) => blocked(a) - blocked(b),
  recipients: (a: Row, b: Row) => a.recipients - b.recipients,
  last: (a: Row, b: Row) => a.last_seen.localeCompare(b.last_seen),
}
type SortKey = keyof typeof SORTS

function blocked(c: Campaign) {
  return c.counts.quarantined + c.counts.rejected
}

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
        className={cn("inline-flex items-center gap-1 text-left whitespace-normal hover:text-foreground", on && "text-foreground")}
      >
        {children}
        <Icon className={cn("size-3 shrink-0", !on && "opacity-40")} />
      </button>
    </TableHead>
  )
}

/** Who sent it: the first sender, and how many more. Attacker text, shown as text. */
function SenderLine({ c }: { c: Campaign }) {
  const { t } = useTranslation()
  const first = c.senders[0] ?? c.sender_domains[0] ?? t("campaigns.unknownSender")
  return (
    <span className="flex min-w-0 items-baseline gap-1.5">
      <span className="truncate font-mono text-[13px] font-semibold">{first}</span>
      {c.senders_total > 1 && (
        <span className="shrink-0 text-xs text-muted-foreground">+{fmtInt(c.senders_total - 1)}</span>
      )}
    </span>
  )
}

export function GotThrough({ c }: { c: Campaign }) {
  const { t } = useTranslation()
  if (!c.got_through) return null
  return (
    <Chip
      tone="red"
      title={t("campaigns.gotThroughTitle", { delivered: c.counts.delivered, tagged: c.counts.tagged })}
      className="h-5 px-1.5 text-[11px]"
    >
      <MailWarningIcon className="size-3" />
      {t("campaigns.gotThrough", { count: c.got_through })}
    </Chip>
  )
}

/** One labelled list in the panel. */
function Section({
  title,
  icon,
  count,
  children,
}: {
  title: string
  icon: React.ComponentType<{ className?: string }>
  count?: number
  children: React.ReactNode
}) {
  return (
    <Card>
      <CardHeader title={title} icon={icon} count={count} />
      <CardContent>{children}</CardContent>
    </Card>
  )
}

const listClass = "flex flex-col divide-y overflow-hidden rounded-lg border bg-row"

function techniqueList(t: TFunction, list: Technique[]) {
  return list.map((x) => t(`technique.${x}`, { defaultValue: x })).join(", ")
}


/**
 * One sender of the campaign. The row keeps a slot on the right for
 * actions on the sender (the blocklist adds "Block sender" there).
 */
function SenderRow({ address, actions }: { address: string; actions?: React.ReactNode }) {
  return (
    <li className="flex min-h-9 items-center gap-3 px-3 py-1.5" data-sender={address}>
      <span className="min-w-0 flex-1 font-mono text-[13px] break-all">{address}</span>
      {actions && <span className="flex shrink-0 items-center gap-1">{actions}</span>}
    </li>
  )
}

function Counts({ c }: { c: Campaign }) {
  const { t } = useTranslation()
  const cells: [string, number, string?][] = [
    [t("campaigns.counts.messages"), c.messages],
    [t("campaigns.counts.recipients"), c.recipients],
    [t("campaigns.counts.delivered"), c.counts.delivered, c.counts.delivered ? "text-tone-red" : undefined],
    [t("campaigns.counts.tagged"), c.counts.tagged, c.counts.tagged ? "text-tone-amber" : undefined],
    [t("campaigns.counts.quarantined"), c.counts.quarantined],
    [t("campaigns.counts.rejected"), c.counts.rejected],
  ]
  return (
    <div className="grid grid-cols-3 gap-2 @lg:grid-cols-6">
      {cells.map(([label, n, tone]) => (
        <div key={label} className="flex min-w-0 flex-col gap-0.5 rounded-md border px-3 py-2">
          <span className="truncate text-xs text-muted-foreground" title={label}>
            {label}
          </span>
          <span className={cn("text-xl tabular-nums", tone)}>{fmtInt(n)}</span>
        </div>
      ))}
    </div>
  )
}

function CampaignPanel({ c, win }: { c: Campaign; win: Window }) {
  const { t } = useTranslation()
  const q = useCampaign(c.id, win)
  const d: CampaignDetail | undefined = q.data
  return (
    <div className="@container flex flex-col gap-5">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-1.5">
          <GotThrough c={c} />
          {c.techniques.map((t) => (
            <TechniqueChip key={t} value={t} />
          ))}
        </div>
        <h2 className="text-lg leading-snug font-medium break-words">{describeCampaign(c, t)}</h2>
        <div className="text-xs text-muted-foreground">
          {t("campaigns.span", { from: fmtDateTime(c.first_seen), to: fmtDateTime(c.last_seen) })}
          {c.held > 0 && <> · {t("campaigns.heldNow", { count: c.held })}</>}
        </div>
      </div>
      <Counts c={c} />

      <div className="grid gap-5 @2xl:grid-cols-2">
        <Section title={t("campaigns.senders")} icon={UserRoundIcon} count={c.senders_total}>
          <ul className={listClass}>
            {c.senders.map((s) => (
              <SenderRow key={s} address={s} actions={<BlockSender from={s} />} />
            ))}
            {c.senders_total > c.senders.length && (
              <li className="px-3 py-1.5 text-xs text-muted-foreground">
                {t("campaigns.more", { count: c.senders_total - c.senders.length })}
              </li>
            )}
          </ul>
          {c.sender_domains.length > 0 && (
            <div className="mt-2 flex flex-wrap gap-1.5">
              {c.sender_domains.map((s) => (
                <Chip key={s} tone="gray" className="font-mono text-[11px]">
                  {s}
                </Chip>
              ))}
            </div>
          )}
        </Section>
        <Section title={t("campaigns.linkDomains")} icon={GlobeIcon} count={c.link_domains_total}>
          {c.link_domains.length ? (
            <ul className={listClass}>
              {c.link_domains.map((s) => (
                <li key={s} className="px-3 py-1.5">
                  <DefangedDomain value={s} className="text-[13px]" />
                </li>
              ))}
            </ul>
          ) : (
            <span className="text-sm text-muted-foreground">{t("common.none")}</span>
          )}
          {(c.lookalikes.length > 0 || c.newest_domain) && (
            <ul className="mt-2 flex flex-col gap-1 text-sm">
              {c.lookalikes.map((l) => (
                <li key={l.domain + l.imitates} className="text-muted-foreground">
                  {rich(t("campaigns.imitates", { domain: slot("d"), imitates: slot("i") }), {
                    d: <span className="font-mono text-foreground">{l.domain}</span>,
                    i: <span className="font-mono text-foreground">{l.imitates}</span>,
                  })}
                </li>
              ))}
              {c.newest_domain && (
                <li>
                  <span className="font-mono">{c.newest_domain.domain}</span>{" "}
                  <span className="text-muted-foreground">
                    {t("campaigns.registered", { count: c.newest_domain.age_days })}
                  </span>
                </li>
              )}
            </ul>
          )}
        </Section>
      </div>

      <Section title={t("campaigns.subjects")} icon={TextQuoteIcon} count={c.subjects.length}>
        <ul className={listClass}>
          {c.subjects.map((s) => (
            <li key={s} className="px-3 py-1.5 text-sm break-words">
              {s || <span className="text-muted-foreground italic">{t("common.noSubject")}</span>}
            </li>
          ))}
        </ul>
      </Section>

      <Section title={t("campaigns.rules")} icon={ListChecksIcon} count={c.rules.length}>
        <ul className={listClass}>
          {c.rules.map((r) => (
            <li key={r.rule_id}>
              <Link
                to={`/rules?rule=${encodeURIComponent(r.rule_id)}&since=${win}`}
                className="flex items-center justify-between gap-3 px-3 py-1.5 hover:bg-row-hover"
              >
                <span className="truncate font-mono text-[13px] font-semibold">{r.rule_id}</span>
                <span className="text-sm tabular-nums">{fmtInt(r.count)}</span>
              </Link>
            </li>
          ))}
        </ul>
      </Section>

      <Section title={t("campaigns.messages")} icon={InboxIcon} count={c.messages}>
        {q.isPending ? (
          <LoadingBlock className="h-32" />
        ) : q.isError ? (
          <ErrorState error={q.error} onRetry={() => void q.refetch()} />
        ) : (
          <ul className={listClass}>
            {(d?.message_list ?? []).map((m) => {
              const from = parseAddress(m.header_from)
              return (
                <li key={m.id}>
                  <Link
                    to={`/messages?id=${encodeURIComponent(m.id)}`}
                    className="grid grid-cols-[1fr_auto] items-center gap-x-3 gap-y-0.5 px-3 py-2 hover:bg-row-hover"
                  >
                    <span className="truncate text-sm">
                      {m.subject || <span className="text-muted-foreground italic">{t("common.noSubject")}</span>}
                    </span>
                    <span className="flex items-center gap-1 justify-self-end">
                      <span className="mr-1 font-mono text-xs tabular-nums">{m.score}</span>
                      <DispositionBadge value={m.disposition} />
                      <StateBadge value={m.state} />
                    </span>
                    <span className="truncate font-mono text-[11px] text-muted-foreground">
                      {t("campaigns.messageLine", { from: from.address || m.mail_from || "<>", to: m.rcpt_to.join(", ") })}
                    </span>
                    <span className="justify-self-end text-[11px] text-muted-foreground" title={fmtDateTime(m.received_at)}>
                      {fmtRelative(m.received_at)}
                    </span>
                  </Link>
                </li>
              )
            })}
          </ul>
        )}
      </Section>
    </div>
  )
}

function matches(c: Row, t: string) {
  return (
    c.text.toLowerCase().includes(t) ||
    c.description.toLowerCase().includes(t) ||
    c.senders.some((s) => s.includes(t)) ||
    c.sender_domains.some((s) => s.includes(t)) ||
    c.link_domains.some((s) => s.includes(t)) ||
    c.subjects.some((s) => s.toLowerCase().includes(t)) ||
    c.rules.some((r) => r.rule_id.toLowerCase().includes(t))
  )
}

export function CampaignsPage() {
  const { t } = useTranslation()
  const [win, setWin] = useWindow()
  const q = useCampaigns(win)
  const [params, set] = useParam()
  const { openId, open } = useOpenItem("campaign")
  const text = params.get("q") ?? ""
  const technique = (params.get("technique") ?? undefined) as Technique | undefined
  const got = params.get("got") === "1"
  const sortParam = params.get("sort") ?? "-risk"
  const dir = sortParam.startsWith("-") ? -1 : 1
  const sortKey = sortParam.replace(/^-/, "")
  const sort: SortKey = sortKey in SORTS ? (sortKey as SortKey) : "risk"
  const sortBy = (k: SortKey) => set({ sort: sort === k ? (dir === 1 ? `-${k}` : k) : `-${k}` })
  const active = FILTER_KEYS.filter((k) => params.get(k)).length
  const reset = () => set(Object.fromEntries(FILTER_KEYS.map((k) => [k, undefined])))
  const commitQ = React.useCallback((v: string) => set({ q: v.trim() || undefined }), [set])

  const all: Row[] = React.useMemo(
    () => (q.data?.items ?? []).map((c, i, a) => ({ ...c, rank: a.length - i, text: describeCampaign(c, t) })),
    [q.data, t]
  )
  const present = TECHNIQUE_ORDER.filter((t) => all.some((c) => c.techniques.includes(t)))
  const rows = React.useMemo(() => {
    const t = text.trim().toLowerCase()
    return all
      .filter((c) => !technique || c.techniques.includes(technique))
      .filter((c) => !got || c.got_through > 0)
      .filter((c) => !t || matches(c, t))
      .sort((a, b) => dir * SORTS[sort](a, b) || b.rank - a.rank)
  }, [all, text, technique, got, sort, dir])
  const openCampaign = openId ? all.find((c) => c.id === openId) : undefined
  const wide = !openId

  return (
    <Page
      aside={
        openId && (
          <SidePanel label={t("campaigns.campaign")} title={t("campaigns.campaign")} onClose={() => open(undefined)}>
            {openCampaign ? (
              <CampaignPanel c={openCampaign} win={win} />
            ) : q.isPending ? (
              <LoadingBlock />
            ) : (
              <EmptyState title={t("campaigns.noSuch")}>{t("campaigns.notInWindow")}</EmptyState>
            )}
          </SidePanel>
        )
      }
    >
      <PageHeader
        crumbs={[{ label: t("nav.overview"), to: "/" }, { label: t("nav.campaigns") }]}
        title={t("campaigns.title")}
        actions={<WindowPicker value={win} onChange={setWin} />}
      />
      <FilterBar
        end={
          <>
            {!!all.length && (
              <span className="text-sm whitespace-nowrap text-muted-foreground">
                {rows.length === all.length
                  ? t("campaigns.count", { count: all.length })
                  : t("common.shownOf", { shown: rows.length, total: all.length })}
              </span>
            )}
            <RefreshButton keys={[["campaigns"]]} />
          </>
        }
        search={
          <SearchInput
            value={text}
            onCommit={commitQ}
            placeholder={t("campaigns.searchPlaceholder")}
            label={t("campaigns.searchLabel")}
          />
        }
      >
        <FacetMenu
          label={t("campaigns.technique")}
          value={technique}
          onChange={(v) => set({ technique: v })}
          options={present.map((t) => ({ value: t, label: <TechniqueChip value={t} /> }))}
        />
        <Button
          variant="outline"
          aria-pressed={got}
          onClick={() => set({ got: got ? undefined : "1" })}
          className={cn(got && "border-active bg-active/10 text-active")}
        >
          <MailWarningIcon /> {t("campaigns.gotThroughFilter")}
        </Button>
        <ResetFilters count={active} onReset={reset} />
      </FilterBar>
      {q.isPending ? (
        <LoadingRows rows={10} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !rows.length ? (
        <EmptyState title={all.length ? t("campaigns.noMatch") : t("campaigns.empty")} icon={MegaphoneIcon} />
      ) : (
        <Table>
          <TableHeader>
            <tr>
              <SortHead k="risk" sort={sort} dir={dir} onSort={sortBy} className="w-full">
                {t("campaigns.col.campaign")}
              </SortHead>
              {wide && <TableHead className="w-64">{t("campaigns.col.techniques")}</TableHead>}
              <SortHead k="messages" sort={sort} dir={dir} onSort={sortBy} className="w-20 [&>button]:float-right">
                {t("campaigns.col.messages")}
              </SortHead>
              <SortHead k="got" sort={sort} dir={dir} onSort={sortBy} className="w-24 [&>button]:float-right">
                {t("campaigns.col.through")}
              </SortHead>
              {wide && (
                <SortHead k="blocked" sort={sort} dir={dir} onSort={sortBy} className="w-24 [&>button]:float-right">
                  {t("campaigns.col.blocked")}
                </SortHead>
              )}
              {wide && (
                <SortHead k="recipients" sort={sort} dir={dir} onSort={sortBy} className="w-20 [&>button]:float-right">
                  {t("campaigns.col.recipients")}
                </SortHead>
              )}
              <SortHead k="last" sort={sort} dir={dir} onSort={sortBy} className="w-32">
                {t("campaigns.col.lastSeen")}
              </SortHead>
            </tr>
          </TableHeader>
          <TableBody>
            {rows.map((c) => {
              const isOpen = c.id === openId
              return (
                <TableRow
                  key={c.id}
                  id={`campaign-${c.id}`}
                  className={cn("cursor-pointer", isOpen && "[&>td]:bg-active/[0.07]")}
                  data-state={isOpen ? "selected" : undefined}
                  onClick={() => open(c.id)}
                >
                  <TableCell className="max-w-0 py-2">
                    <SenderLine c={c} />
                    <div
                      className={cn("mt-0.5 text-sm text-label", wide ? "truncate" : "line-clamp-2")}
                      title={wide ? c.text : undefined}
                    >
                      {c.text}
                    </div>
                    {!wide && c.techniques.length > 0 && (
                      <div className="mt-1 flex flex-wrap gap-1">
                        {c.techniques.slice(0, 4).map((t) => (
                          <TechniqueChip key={t} value={t} />
                        ))}
                      </div>
                    )}
                  </TableCell>
                  {wide && (
                    <TableCell>
                      <div className="flex flex-wrap gap-1">
                        {c.techniques.slice(0, 5).map((t) => (
                          <TechniqueChip key={t} value={t} />
                        ))}
                        {c.techniques.length > 5 && (
                          <span className="text-xs text-muted-foreground" title={techniqueList(t, c.techniques.slice(5))}>
                            +{c.techniques.length - 5}
                          </span>
                        )}
                      </div>
                    </TableCell>
                  )}
                  <TableCell className="text-right tabular-nums">{fmtInt(c.messages)}</TableCell>
                  <TableCell className={cn("text-right tabular-nums", c.got_through ? "font-semibold text-tone-red" : "text-muted-foreground")}>
                    {fmtInt(c.got_through)}
                  </TableCell>
                  {wide && <TableCell className="text-right tabular-nums text-label">{fmtInt(blocked(c))}</TableCell>}
                  {wide && <TableCell className="text-right tabular-nums text-label">{fmtInt(c.recipients)}</TableCell>}
                  <TableCell className="text-sm whitespace-nowrap text-muted-foreground" title={fmtDateTime(c.last_seen)}>
                    {fmtRelative(c.last_seen)}
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      )}
    </Page>
  )
}
