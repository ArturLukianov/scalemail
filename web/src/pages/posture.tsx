import * as React from "react"
import { useQueryClient } from "@tanstack/react-query"
import { useTranslation } from "react-i18next"
import {
  ChevronDownIcon,
  GlobeIcon,
  ListChecksIcon,
  LoaderCircleIcon,
  LockIcon,
  RefreshCwIcon,
  ShieldCheckIcon,
  ShieldOffIcon,
} from "lucide-react"

import { useMe } from "@/api/auth"
import {
  ApiError,
  POSTURE_FAMILIES,
  POSTURE_STATUSES,
  POSTURE_WINDOWS,
  type PostureCheck,
  type PostureDomain,
  type PostureFamilyTile,
  type PostureWindow,
} from "@/api/client"
import { usePosture, usePostureCheck, usePostureDomain } from "@/api/hooks"
import { FacetMenu, FilterBar, ResetFilters, SearchInput } from "@/components/filters"
import { Page, PageHeader, SidePanel } from "@/components/page"
import { SortHead, StatusBadge } from "@/components/posture-bits"
import { CheckPanel, FamilyPanel, ReportPanel, SourcePanel } from "@/components/posture-panels"
import { DmarcTab, TlsTab } from "@/components/posture-reports"
import { EmptyState, ErrorState, LoadingBlock, LoadingRows } from "@/components/states"
import { useToast } from "@/components/toast"
import { Button } from "@/components/ui/button"
import { Menu, MenuContent, MenuRadioGroup, MenuRadioItem, MenuTrigger } from "@/components/ui/menu"
import { Table, TableBody, TableCell, TableHeader, TableRow } from "@/components/ui/table"
import { useHotkeys } from "@/hooks/use-hotkeys"
import { useParam } from "@/hooks/use-param"
import { useSort } from "@/hooks/use-sort"
import { errorText } from "@/lib/auth"
import { fmtDateTime, fmtRelative } from "@/lib/format"
import {
  checkKey,
  checkLabel,
  FAMILY_ICON,
  familyLabel,
  isProblem,
  postureText,
  STATUS_ICON,
  STATUS_TONE,
  statusRank,
} from "@/lib/posture"
import { TONE_TEXT } from "@/lib/tones"
import { cn } from "@/lib/utils"

const TABS = [
  { key: "checks", icon: ListChecksIcon },
  { key: "dmarc", icon: ShieldCheckIcon },
  { key: "tls", icon: LockIcon },
] as const
type TabKey = (typeof TABS)[number]["key"]

/** Side panel keys; one is open at a time. */
const PANELS = ["family", "check", "source", "report"] as const
type PanelKey = (typeof PANELS)[number]

const BORDER: Record<string, string> = {
  ok: "border-l-tone-green",
  info: "border-l-tone-blue",
  warn: "border-l-tone-amber",
  fail: "border-l-tone-red",
  unknown: "border-l-tone-gray",
}

type Row = PostureCheck & { key: string; text: string; label: string }

const SORT_KEYS = ["check", "target", "status", "result", "since", "checked"] as const
type SortKey = (typeof SORT_KEYS)[number]

const familyOrder = (f: string) => {
  const i = POSTURE_FAMILIES.indexOf(f as (typeof POSTURE_FAMILIES)[number])
  return i < 0 ? POSTURE_FAMILIES.length : i
}

const SORTS: Record<SortKey, (a: Row, b: Row) => number> = {
  check: (a, b) => familyOrder(a.family) - familyOrder(b.family) || a.label.localeCompare(b.label),
  target: (a, b) => a.target.localeCompare(b.target),
  status: (a, b) => statusRank(a.status) - statusRank(b.status),
  result: (a, b) => a.text.localeCompare(b.text),
  since: (a, b) => a.since.localeCompare(b.since),
  checked: (a, b) => a.checked_at.localeCompare(b.checked_at),
}

function DomainPicker({ value, domains, onChange }: { value: string; domains: string[]; onChange: (d: string) => void }) {
  const { t } = useTranslation()
  return (
    <Menu>
      <MenuTrigger
        aria-label={t("posture.domain")}
        className="inline-flex h-9 items-center gap-2 rounded-md border px-3 font-mono text-sm outline-none hover:bg-accent focus-visible:ring-2 focus-visible:ring-ring aria-expanded:bg-accent"
      >
        <GlobeIcon className="size-4 text-brand" />
        <span className="max-w-64 truncate">{value}</span>
        <ChevronDownIcon className="size-3.5 opacity-60" />
      </MenuTrigger>
      <MenuContent>
        <MenuRadioGroup value={value} onValueChange={(v) => onChange(String(v))}>
          {domains.map((d) => (
            <MenuRadioItem key={d} value={d} className="font-mono">
              {d}
            </MenuRadioItem>
          ))}
        </MenuRadioGroup>
      </MenuContent>
    </Menu>
  )
}

function FamilyTile({ f, open, onOpen }: { f: PostureFamilyTile; open: boolean; onOpen: () => void }) {
  const { t } = useTranslation()
  const Icon = FAMILY_ICON[f.family] ?? ListChecksIcon
  const s = f.status in STATUS_TONE ? f.status : "unknown"
  const SIcon = STATUS_ICON[s]
  const text = postureText("result", f.code, f.params)
  return (
    <button
      type="button"
      aria-pressed={open}
      data-family={f.family}
      data-status={s}
      onClick={onOpen}
      className={cn(
        "flex min-w-0 flex-col gap-1 rounded-lg border border-l-4 bg-card px-3 py-2.5 text-left transition-colors outline-none hover:bg-row-hover focus-visible:ring-2 focus-visible:ring-ring",
        BORDER[s],
        open && "bg-active/[0.07]"
      )}
    >
      <span className="flex min-w-0 items-center gap-2">
        <Icon className="size-4 shrink-0 text-brand" />
        <span className="truncate text-sm font-medium">{familyLabel(f.family)}</span>
        {f.bad > 0 && <span className="text-xs text-muted-foreground tabular-nums">{`${f.bad}/${f.checks}`}</span>}
        <SIcon className={cn("ml-auto size-4 shrink-0", TONE_TEXT[STATUS_TONE[s]])} aria-label={t(`posture.status.${s}`)} />
      </span>
      <span className="truncate text-xs text-label" title={text}>
        {text}
      </span>
    </button>
  )
}

function ChecksTab({
  detail,
  openCheck,
  current,
  narrow,
}: {
  detail: PostureDomain
  openCheck: (key: string) => void
  current?: string
  narrow: boolean
}) {
  const { t } = useTranslation()
  const [params, set] = useParam()
  const status = params.get("status") ?? undefined
  const family = params.get("fam") ?? undefined
  const text = params.get("q") ?? ""
  const { sort, dir, by } = useSort<SortKey>(params.get("sort"), SORT_KEYS, "-status", (v) => set({ sort: v }))
  const commitQ = React.useCallback((v: string) => set({ q: v.trim() || undefined }), [set])
  const active = [status, family, text].filter(Boolean).length
  // A few dozen checks: built on every render, so the texts follow the language.
  const all: Row[] = detail.checks.map((c) => ({
    ...c,
    key: checkKey(c),
    text: postureText("result", c.code, c.params),
    label: `${familyLabel(c.family)} ${checkLabel(c.name)}`,
  }))
  const present = POSTURE_FAMILIES.filter((f) => all.some((c) => c.family === f))
  const q = text.trim().toLowerCase()
  const rows = all
    .filter((c) => !status || (status === "problems" ? isProblem(c.status) : c.status === status))
    .filter((c) => !family || c.family === family)
    .filter((c) => !q || c.label.toLowerCase().includes(q) || c.target.toLowerCase().includes(q) || c.text.toLowerCase().includes(q) || c.code.includes(q))
    .sort((a, b) => dir * SORTS[sort](a, b) || SORTS.check(a, b))

  return (
    <div className="flex flex-col gap-4">
      <FilterBar
        search={<SearchInput value={text} onCommit={commitQ} placeholder={t("posture.filter.search")} label={t("posture.filter.searchLabel")} />}
        end={
          <span className="text-sm whitespace-nowrap text-muted-foreground">
            {rows.length === all.length ? all.length : t("common.shownOf", { shown: rows.length, total: all.length })}
          </span>
        }
      >
        <FacetMenu
          label={t("posture.filter.status")}
          value={status}
          onChange={(v) => set({ status: v })}
          options={[
            { value: "problems", label: t("posture.filter.problems") },
            ...POSTURE_STATUSES.map((s) => ({ value: s, label: t(`posture.status.${s}`) })),
          ]}
        />
        <FacetMenu
          label={t("posture.filter.family")}
          value={family}
          onChange={(v) => set({ fam: v })}
          options={present.map((f) => ({ value: f, label: familyLabel(f) }))}
        />
        <ResetFilters count={active} onReset={() => set({ status: undefined, fam: undefined, q: undefined })} />
      </FilterBar>
      {!rows.length ? (
        <EmptyState title={all.length ? t("posture.noMatch") : t("posture.noChecks")} icon={ListChecksIcon} />
      ) : (
        <Table>
          <TableHeader>
            <tr>
              <SortHead k="check" sort={sort} dir={dir} onSort={by} className="w-56">
                {t("posture.col.check")}
              </SortHead>
              <SortHead k="target" sort={sort} dir={dir} onSort={by} className="w-56">
                {t("posture.col.target")}
              </SortHead>
              <SortHead k="status" sort={sort} dir={dir} onSort={by} className="w-28">
                {t("posture.col.status")}
              </SortHead>
              <SortHead k="result" sort={sort} dir={dir} onSort={by} className="w-full">
                {t("posture.col.result")}
              </SortHead>
              {!narrow && (
                <SortHead k="since" sort={sort} dir={dir} onSort={by} className="w-28">
                  {t("posture.col.since")}
                </SortHead>
              )}
              {!narrow && (
                <SortHead k="checked" sort={sort} dir={dir} onSort={by} className="w-28">
                  {t("posture.col.checked")}
                </SortHead>
              )}
            </tr>
          </TableHeader>
          <TableBody>
            {rows.map((c) => {
              const isOpen = c.key === current
              return (
                <TableRow
                  key={c.key}
                  data-check={c.key}
                  className={cn("cursor-pointer", isOpen && "[&>td]:bg-active/[0.07]")}
                  data-state={isOpen ? "selected" : undefined}
                  onClick={() => openCheck(c.key)}
                >
                  <TableCell className="whitespace-nowrap">
                    <span className="font-medium">{familyLabel(c.family)}</span>
                    <span className="text-muted-foreground"> · {checkLabel(c.name)}</span>
                  </TableCell>
                  <TableCell className="max-w-56 truncate font-mono text-xs" title={c.target}>
                    {c.target}
                  </TableCell>
                  <TableCell>
                    <StatusBadge value={c.status} />
                  </TableCell>
                  <TableCell className="max-w-0 truncate text-sm" title={c.text}>
                    {c.text}
                  </TableCell>
                  {!narrow && (
                    <TableCell className="text-sm whitespace-nowrap text-muted-foreground" title={fmtDateTime(c.since)}>
                      {fmtRelative(c.since)}
                    </TableCell>
                  )}
                  {!narrow && (
                    <TableCell className="text-sm whitespace-nowrap text-muted-foreground" title={fmtDateTime(c.checked_at)}>
                      {fmtRelative(c.checked_at)}
                    </TableCell>
                  )}
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      )}
    </div>
  )
}

export function PosturePage() {
  const { t } = useTranslation()
  const { can } = useMe()
  const toast = useToast()
  const qc = useQueryClient()
  const [params, set] = useParam()
  // While a manual run goes on in the background: when it started, to tell
  // a fresh answer from the one cached before the run.
  const [waitingSince, setWaitingSince] = React.useState<number | undefined>()
  const ov = usePosture(waitingSince)
  const check = usePostureCheck()

  const domains = ov.data?.domains ?? []
  const summary = domains.find((d) => d.domain === params.get("domain")) ?? domains[0]
  const domain = summary?.domain
  const detailQ = usePostureDomain(domain)
  const detail = detailQ.data?.domain === domain ? detailQ.data : undefined

  const tab: TabKey = TABS.some((x) => x.key === params.get("tab")) ? (params.get("tab") as TabKey) : "checks"
  const rawSince = params.get("since") ?? ""
  const since: PostureWindow = (POSTURE_WINDOWS as readonly string[]).includes(rawSince) ? (rawSince as PostureWindow) : "30d"

  const panel: { kind: PanelKey; value: string } | undefined = PANELS.map((k) => ({ kind: k, value: params.get(k) ?? "" })).find(
    (p) => p.value
  )
  const openPanel = React.useCallback(
    (kind: PanelKey | undefined, value?: string) =>
      set(Object.fromEntries(PANELS.map((k) => [k, k === kind ? value : undefined]))),
    [set]
  )
  useHotkeys({ Escape: () => openPanel(undefined) }, !!panel)

  const finish = React.useCallback(() => {
    void qc.invalidateQueries({ queryKey: ["posture"] })
    void qc.invalidateQueries({ queryKey: ["problems"] })
  }, [qc])

  // The run is over once an answer fetched after it started says so.
  const waiting = waitingSince !== undefined && (ov.dataUpdatedAt <= waitingSince || !!ov.data?.running)
  const handled = React.useRef<number | undefined>(undefined)
  React.useEffect(() => {
    if (waitingSince === undefined || waiting || handled.current === waitingSince) return
    handled.current = waitingSince
    finish()
    toast("success", t("posture.checkDone"))
  }, [waitingSince, waiting, finish, toast, t])

  const runNow = () =>
    check.mutate(domain, {
      onSuccess: (o) => {
        if (o.kind === "limited") toast("error", t("posture.rateLimited", { seconds: o.seconds }))
        else if (o.kind === "running") setWaitingSince(Date.now())
        else {
          finish()
          toast("success", t("posture.checkDone"))
        }
      },
      onError: (e) => toast("error", errorText(e)),
    })
  const busy = check.isPending || waiting

  const offError = ov.error instanceof ApiError && ov.error.status === 404
  const families = detail?.families ?? summary?.families ?? []
  const state = ov.data
  const runLine = state && (
    <span className="text-sm whitespace-nowrap text-muted-foreground" data-testid="posture-runs">
      {state.running ? (
        <span className="inline-flex items-center gap-1.5">
          <LoaderCircleIcon className="size-3.5 animate-spin" /> {t("posture.checking")}
        </span>
      ) : state.last_run ? (
        <span title={fmtDateTime(state.last_run)}>{t("posture.lastRun", { time: fmtRelative(state.last_run) })}</span>
      ) : (
        t("posture.notRun")
      )}
      {state.next_run && !state.running && (
        <span title={fmtDateTime(state.next_run)}>
          {" · "}
          {t("posture.nextRun", { time: fmtRelative(state.next_run) })}
        </span>
      )}
    </span>
  )

  let aside: React.ReactNode = null
  if (panel && domain) {
    let body: React.ReactNode
    let label: string = t("posture.title")
    if (panel.kind === "source") {
      label = t("posture.dmarc.source", { ip: panel.value })
      body = <SourcePanel domain={domain} since={since} ip={panel.value} />
    } else if (panel.kind === "report") {
      label = t("posture.report.title")
      body = <ReportPanel domain={domain} id={panel.value} />
    } else if (!detail) {
      body = detailQ.isError ? <ErrorState error={detailQ.error} onRetry={() => void detailQ.refetch()} /> : <LoadingBlock />
    } else if (panel.kind === "family") {
      label = familyLabel(panel.value)
      body = <FamilyPanel detail={detail} family={panel.value} />
    } else {
      label = t("posture.panel.checks")
      body = <CheckPanel detail={detail} checkId={panel.value} />
    }
    aside = (
      <SidePanel label={label} onClose={() => openPanel(undefined)}>
        {body}
      </SidePanel>
    )
  }

  let content: React.ReactNode
  if (ov.isPending) content = <LoadingRows rows={8} />
  else if (offError || (state && !state.enabled)) content = <EmptyState title={t("posture.off")} icon={ShieldOffIcon} />
  else if (ov.isError) content = <ErrorState error={ov.error} onRetry={() => void ov.refetch()} />
  else if (!domain) content = <EmptyState title={t("posture.noDomains")} icon={GlobeIcon} />
  else {
    content = (
      <>
        {families.length ? (
          <div className="grid grid-cols-[repeat(auto-fill,minmax(13rem,1fr))] gap-2" data-testid="posture-tiles">
            {[...families]
              .sort((a, b) => familyOrder(a.family) - familyOrder(b.family))
              .map((f) => (
                <FamilyTile
                  key={f.family}
                  f={f}
                  open={panel?.kind === "family" && panel.value === f.family}
                  onOpen={() => openPanel("family", f.family)}
                />
              ))}
          </div>
        ) : (
          <EmptyState title={t("posture.notChecked")} icon={ShieldCheckIcon} />
        )}

        <div role="tablist" aria-label={t("posture.title")} className="flex w-full border-b">
          {TABS.map((x) => {
            const label = t(`posture.tabs.${x.key}`)
            return (
              <button
                key={x.key}
                type="button"
                role="tab"
                aria-selected={tab === x.key}
                title={label}
                onClick={() => set({ tab: x.key === "checks" ? undefined : x.key })}
                className={cn(
                  "-mb-px inline-flex h-11 min-w-0 flex-auto items-center justify-center gap-2 border-b-2 border-transparent px-3 text-sm font-semibold whitespace-nowrap text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring",
                  tab === x.key && "border-[#22a34a] text-foreground"
                )}
              >
                <x.icon className="size-4 shrink-0" />
                <span className="min-w-0 truncate">{label}</span>
              </button>
            )
          })}
        </div>

        {tab === "checks" &&
          (detail ? (
            <ChecksTab
              detail={detail}
              openCheck={(k) => openPanel("check", k)}
              current={panel?.kind === "check" ? panel.value : undefined}
              narrow={!!panel}
            />
          ) : detailQ.isError ? (
            <ErrorState error={detailQ.error} onRetry={() => void detailQ.refetch()} />
          ) : (
            <LoadingRows rows={8} />
          ))}
        {tab === "dmarc" && (
          <DmarcTab
            domain={domain}
            since={since}
            setSince={(w) => set({ since: w })}
            failing={params.get("failing") === "1"}
            foreign={params.get("foreign") === "1"}
            setFilter={(f) =>
              set({
                ...(f.failing !== undefined && { failing: f.failing ? "1" : undefined }),
                ...(f.foreign !== undefined && { foreign: f.foreign ? "1" : undefined }),
              })
            }
            source={panel?.kind === "source" ? panel.value : undefined}
            report={panel?.kind === "report" ? panel.value : undefined}
            openSource={(ip) => openPanel("source", ip)}
            openReport={(id) => openPanel("report", id)}
          />
        )}
        {tab === "tls" && (
          <TlsTab
            domain={domain}
            since={since}
            setSince={(w) => set({ since: w })}
            report={panel?.kind === "report" ? panel.value : undefined}
            openReport={(id) => openPanel("report", id)}
          />
        )}
      </>
    )
  }

  return (
    <Page aside={aside}>
      <PageHeader
        crumbs={[{ label: t("nav.policy"), to: "/policy" }, { label: t("nav.posture") }]}
        title={t("posture.title")}
        extra={
          domains.length > 1 && domain ? (
            <DomainPicker
              value={domain}
              domains={domains.map((d) => d.domain)}
              onChange={(d) => set({ domain: d, ...Object.fromEntries(PANELS.map((k) => [k, undefined])) })}
            />
          ) : domain ? (
            <span className="font-mono text-sm text-label">{domain}</span>
          ) : undefined
        }
        actions={
          <>
            {runLine}
            {can("operate") && domain && state?.enabled && (
              <Button variant="outline" onClick={runNow} disabled={busy}>
                {busy ? <LoaderCircleIcon className="animate-spin" /> : <RefreshCwIcon />}
                {t("posture.checkNow")}
              </Button>
            )}
          </>
        }
      />
      {content}
    </Page>
  )
}
