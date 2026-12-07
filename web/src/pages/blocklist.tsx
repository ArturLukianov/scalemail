import * as React from "react"
import { useNavigate } from "react-router"
import {
  BanIcon,
  ChevronLeftIcon,
  ChevronRightIcon,
  FileCogIcon,
  InboxIcon,
  PencilIcon,
  PlusIcon,
  SaveIcon,
  ShieldBanIcon,
  Trash2Icon,
} from "lucide-react"
import { useTranslation } from "react-i18next"

import { useMe } from "@/api/auth"
import { useBlocklist, useBlocklistAction, useBlocklistEntry } from "@/api/blocklist"
import type { BlocklistEntry, BlocklistMatchAction, BlocklistQuery } from "@/api/client"
import { useMessages } from "@/api/hooks"
import { Chip, DispositionBadge } from "@/components/badges"
import { ActionPicker, BlockActionBadge, BlockDialog, ExpirySelect, KindIcon } from "@/components/blocklist"
import { Confirm } from "@/components/confirm"
import { FacetMenu, FilterBar, RefreshButton, ResetFilters, SearchInput } from "@/components/filters"
import { FormField } from "@/components/form-dialog"
import { Page, PageHeader, SidePanel } from "@/components/page"
import { EmptyState, ErrorState, LoadingBlock, LoadingRows } from "@/components/states"
import { useToast } from "@/components/toast"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { useOpenItem, useParam } from "@/hooks/use-param"
import { errorText } from "@/lib/auth"
import { expiryTime, type Expiry } from "@/lib/blocklist"
import { fmtDateTime, fmtInt, fmtRelative, parseAddress } from "@/lib/format"
import { cn } from "@/lib/utils"

const FILTER_KEYS = ["q", "kind", "action", "state", "source"] as const

function ConfigChip({ compact }: { compact?: boolean }) {
  const { t } = useTranslation()
  return (
    <Chip tone="blue" className={compact ? "px-1.5" : undefined} title={t("blocklist.configTitle")}>
      <FileCogIcon className="size-3" aria-label={compact ? t("blocklist.config") : undefined} /> {!compact && t("blocklist.config")}
    </Chip>
  )
}

function Expires({ e }: { e: BlocklistEntry }) {
  const { t } = useTranslation()
  if (!e.expires_at) return <span className="text-muted-foreground">{t("common.never")}</span>
  if (e.expired)
    return (
      <Chip tone="gray" title={fmtDateTime(e.expires_at)}>
        {t("blocklist.expired")}
      </Chip>
    )
  return <span title={fmtDateTime(e.expires_at)}>{fmtRelative(e.expires_at)}</span>
}

function KV({ k, children }: { k: string; children: React.ReactNode }) {
  return (
    <>
      <dt className="text-muted-foreground">{k}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </>
  )
}

function EditForm({ e }: { e: BlocklistEntry }) {
  const { t } = useTranslation()
  const action = useBlocklistAction()
  const toast = useToast()
  const [act, setAct] = React.useState<BlocklistMatchAction>(e.action)
  const [note, setNote] = React.useState(e.note)
  const [expiry, setExpiry] = React.useState<Expiry | "keep">("keep")
  const [error, setError] = React.useState<string>()
  const changed = act !== e.action || note.trim() !== e.note || expiry !== "keep"
  return (
    <form
      className="flex flex-col gap-4"
      onSubmit={(ev) => {
        ev.preventDefault()
        setError(undefined)
        const body: { action?: BlocklistMatchAction; note?: string; expires_at?: string | null } = {}
        if (act !== e.action) body.action = act
        if (note.trim() !== e.note) body.note = note.trim()
        if (expiry !== "keep") body.expires_at = expiryTime(expiry) ?? null
        action.mutate(
          { kind: "edit", id: e.id, body },
          {
            onSuccess: () => {
              toast("success", t("blocklist.changed", { value: e.display }))
              setExpiry("keep")
            },
            onError: (err) => setError(errorText(err)),
          }
        )
      }}
    >
      <FormField label={t("blocklist.action")}>
        <ActionPicker value={act} onChange={setAct} />
      </FormField>
      <div className="grid grid-cols-[minmax(0,1fr)_auto] gap-3">
        <FormField label={t("blocklist.note")} htmlFor="bl-edit-note">
          <Input id="bl-edit-note" maxLength={300} value={note} onChange={(ev) => setNote(ev.target.value)} />
        </FormField>
        <FormField label={t("blocklist.expires")} htmlFor="bl-edit-expiry">
          <ExpirySelect id="bl-edit-expiry" keep value={expiry} onChange={setExpiry} />
        </FormField>
      </div>
      {error && (
        <p role="alert" className="text-sm break-words text-tone-red">
          {error}
        </p>
      )}
      <div>
        <Button type="submit" size="sm" disabled={!changed || action.isPending}>
          <SaveIcon /> {t("common.save")}
        </Button>
      </div>
    </form>
  )
}

function EntryPanel({ id, onDeleted }: { id: number; onDeleted: () => void }) {
  const { t } = useTranslation()
  const q = useBlocklistEntry(id)
  const operate = useMe().can("operate")
  const action = useBlocklistAction()
  const toast = useToast()
  const navigate = useNavigate()
  const [confirm, setConfirm] = React.useState(false)
  const e = q.data
  const msgs = useMessages(e ? { q: e.value } : {})
  if (q.isPending) return <LoadingBlock />
  if (q.isError || !e) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const editable = operate && e.source === "console"
  const recent = msgs.data?.pages[0]?.items.slice(0, 10) ?? []
  return (
    <div className="flex flex-col gap-5">
      <div className="flex flex-col gap-2">
        <div className="flex flex-wrap items-center gap-2">
          <BlockActionBadge action={e.action} />
          {e.source === "config" && <ConfigChip />}
          {e.expired && <Chip tone="gray">{t("blocklist.expired")}</Chip>}
          {editable && (
            <Button variant="destructive" size="xs" className="ml-auto" onClick={() => setConfirm(true)} disabled={action.isPending}>
              <Trash2Icon /> {t("common.delete")}
            </Button>
          )}
        </div>
        <h2 className="flex items-center gap-2 font-mono text-xl font-semibold break-all">
          <KindIcon kind={e.kind} className="size-5" />
          {e.display}
        </h2>
        {e.display !== e.value && <span className="font-mono text-xs text-muted-foreground">{e.value}</span>}
      </div>
      <Card>
        <CardContent className="pt-4">
          <dl className="grid grid-cols-[minmax(6rem,auto)_1fr] gap-x-4 gap-y-2 text-sm">
            <KV k={t("blocklist.field.kind")}>{e.kind === "domain" ? t("blocklist.domainAndSubs") : t("blocklist.kind.address")}</KV>
            <KV k={t("blocklist.field.note")}>{e.note || <span className="text-muted-foreground">-</span>}</KV>
            <KV k={t("blocklist.field.addedBy")}>
              <span className="font-mono text-xs">{e.created_by || "-"}</span>
            </KV>
            <KV k={t("blocklist.field.added")}>{fmtDateTime(e.created_at)}</KV>
            <KV k={t("blocklist.field.changed")}>{fmtDateTime(e.updated_at)}</KV>
            <KV k={t("blocklist.field.expires")}>
              <Expires e={e} />
            </KV>
            <KV k={t("blocklist.field.hits")}>{fmtInt(e.hits)}</KV>
            <KV k={t("blocklist.field.lastHit")}>
              {e.last_hit_at
                ? t("blocklist.lastHit", { relative: fmtRelative(e.last_hit_at), date: fmtDateTime(e.last_hit_at) })
                : t("common.never")}
            </KV>
          </dl>
        </CardContent>
      </Card>
      {editable && (
        <Card>
          <CardHeader title={t("common.edit")} icon={PencilIcon} />
          <CardContent>
            <EditForm key={`${e.id}-${e.updated_at}`} e={e} />
          </CardContent>
        </Card>
      )}
      <Card>
        <CardHeader title={t("blocklist.messages")} icon={InboxIcon} />
        <CardContent>
          {msgs.isPending ? (
            <LoadingBlock className="h-24" />
          ) : !recent.length ? (
            <EmptyState title={t("blocklist.noMessages")} className="py-6" />
          ) : (
            <ul className="flex flex-col divide-y overflow-hidden rounded-lg border bg-row">
              {recent.map((m) => (
                <li key={m.id}>
                  <button
                    type="button"
                    onClick={() => navigate(`/messages?q=${encodeURIComponent(e.value)}&id=${encodeURIComponent(m.id)}`)}
                    className="grid w-full grid-cols-[1fr_auto] items-center gap-x-3 gap-y-0.5 px-3 py-2 text-left hover:bg-row-hover"
                  >
                    <span className="truncate text-sm">{m.subject || <span className="text-muted-foreground italic">{t("common.noSubject")}</span>}</span>
                    <DispositionBadge value={m.disposition} />
                    <span className="truncate font-mono text-[11px] text-muted-foreground">
                      {parseAddress(m.header_from).address || m.mail_from || "<>"}
                    </span>
                    <span className="justify-self-end text-[11px] text-muted-foreground">{fmtRelative(m.received_at)}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </CardContent>
      </Card>
      <Confirm
        open={confirm}
        onOpenChange={setConfirm}
        title={t("blocklist.removeTitle", { value: e.display })}
        confirmLabel={t("common.delete")}
        destructive
        onConfirm={() =>
          action.mutate(
            { kind: "delete", id: e.id },
            {
              onSuccess: () => {
                toast("success", t("blocklist.removed", { value: e.display }))
                onDeleted()
              },
              onError: (err) => toast("error", errorText(err)),
            }
          )
        }
      >
        {e.kind === "address" ? t("blocklist.removeAddress") : t("blocklist.removeDomain")}
      </Confirm>
    </div>
  )
}

export function BlocklistPage() {
  const { t } = useTranslation()
  const [params, set] = useParam()
  const { openId, open } = useOpenItem("id")
  const operate = useMe().can("operate")
  const [adding, setAdding] = React.useState(false)
  const text = params.get("q") ?? ""
  const pick = <T extends string>(k: string, allowed: readonly T[]) => {
    const v = params.get(k)
    return v && (allowed as readonly string[]).includes(v) ? (v as T) : undefined
  }
  const filter: Omit<BlocklistQuery, "cursor" | "limit"> = {}
  if (text) filter.q = text
  const kind = pick("kind", ["address", "domain"] as const)
  const act = pick("action", ["reject", "quarantine"] as const)
  const state = pick("state", ["active", "expired"] as const)
  const source = pick("source", ["console", "config"] as const)
  if (kind) filter.kind = kind
  if (act) filter.action = act
  if (state) filter.state = state
  if (source) filter.source = source
  const active = FILTER_KEYS.filter((k) => params.get(k)).length
  const reset = () => set(Object.fromEntries(FILTER_KEYS.map((k) => [k, undefined])))
  const commitQ = React.useCallback((v: string) => set({ q: v.trim() || undefined }), [set])

  const q = useBlocklist(filter)
  const pages = q.data?.pages ?? []
  const total = pages[0]?.total ?? 0
  const filterKey = JSON.stringify(filter)
  const [pageState, setPageState] = React.useState({ key: filterKey, i: 0 })
  const pageIndex = pageState.key === filterKey ? Math.min(pageState.i, Math.max(0, pages.length - 1)) : 0
  const setPage = (i: number) => setPageState({ key: filterKey, i })
  const rows = pages[pageIndex]?.items ?? []
  const hasNext = pageIndex + 1 < pages.length || q.hasNextPage
  const first = pages.slice(0, pageIndex).reduce((n, p) => n + p.items.length, 0)
  const next = async () => {
    if (pageIndex + 1 < pages.length) setPage(pageIndex + 1)
    else if (q.hasNextPage) {
      await q.fetchNextPage()
      setPage(pageIndex + 1)
    }
  }
  const openNum = openId && /^\d+$/.test(openId) ? Number(openId) : undefined
  const wide = !openId

  return (
    <Page
      aside={
        openId && (
          <SidePanel label={t("blocklist.entry")} title={t("blocklist.entry")} onClose={() => open(undefined)}>
            {openNum !== undefined ? (
              <EntryPanel key={openNum} id={openNum} onDeleted={() => open(undefined)} />
            ) : (
              <EmptyState title={t("blocklist.noSuchEntry")} />
            )}
          </SidePanel>
        )
      }
    >
      <PageHeader
        crumbs={[{ label: t("nav.overview"), to: "/" }, { label: t("nav.policy"), to: "/policy" }, { label: t("nav.blocklist") }]}
        title={t("blocklist.title")}
        actions={
          operate && (
            <Button size="sm" onClick={() => setAdding(true)}>
              <PlusIcon /> {t("common.add")}
            </Button>
          )
        }
      />
      <FilterBar
        search={
          <SearchInput value={text} onCommit={commitQ} placeholder={t("blocklist.searchPlaceholder")} label={t("blocklist.searchLabel")} />
        }
        end={
          <>
            {!q.isPending && (
              <span className="text-sm whitespace-nowrap text-muted-foreground">
                {t("blocklist.count", { count: total })}
              </span>
            )}
            <RefreshButton keys={[["blocklist"]]} />
          </>
        }
      >
        <FacetMenu
          label={t("blocklist.field.kind")}
          value={kind}
          onChange={(v) => set({ kind: v })}
          options={[
            { value: "address", label: <><KindIcon kind="address" /> {t("blocklist.kind.address")}</> },
            { value: "domain", label: <><KindIcon kind="domain" /> {t("blocklist.kind.domain")}</> },
          ]}
        />
        <FacetMenu
          label={t("blocklist.action")}
          value={act}
          onChange={(v) => set({ action: v })}
          options={[
            { value: "reject", label: <BlockActionBadge action="reject" className="h-5" /> },
            { value: "quarantine", label: <BlockActionBadge action="quarantine" className="h-5" /> },
          ]}
        />
        <FacetMenu
          label={t("blocklist.state")}
          value={state}
          onChange={(v) => set({ state: v })}
          options={[
            { value: "active", label: t("blocklist.active") },
            { value: "expired", label: t("blocklist.expired") },
          ]}
        />
        <FacetMenu
          label={t("blocklist.source")}
          value={source}
          onChange={(v) => set({ source: v })}
          options={[
            { value: "console", label: t("blocklist.console") },
            { value: "config", label: t("blocklist.configFile") },
          ]}
        />
        <ResetFilters count={active} onReset={reset} />
      </FilterBar>
      {q.isPending ? (
        <LoadingRows rows={10} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !rows.length ? (
        <EmptyState title={active ? t("blocklist.noMatch") : t("blocklist.empty")} icon={ShieldBanIcon}>
          {!active && operate && (
            <Button size="sm" variant="outline" onClick={() => setAdding(true)}>
              <BanIcon /> {t("blocklist.blockASender")}
            </Button>
          )}
        </EmptyState>
      ) : (
        <div className="flex flex-col gap-4">
          <Table>
            <TableHeader>
              <tr>
                <TableHead className={wide ? "w-[26%]" : undefined}>{t("blocklist.col.value")}</TableHead>
                <TableHead className="w-32">{t("blocklist.col.action")}</TableHead>
                {wide && <TableHead className="w-[22%]">{t("blocklist.col.note")}</TableHead>}
                {wide && <TableHead className="w-32">{t("blocklist.col.addedBy")}</TableHead>}
                {wide && <TableHead className="w-44">{t("blocklist.col.added")}</TableHead>}
                <TableHead className="w-32">{t("blocklist.col.expires")}</TableHead>
                <TableHead className="w-24 text-right">{t("blocklist.col.hits")}</TableHead>
                {wide && <TableHead className="w-36">{t("blocklist.col.lastHit")}</TableHead>}
              </tr>
            </TableHeader>
            <TableBody>
              {rows.map((e) => {
                const isOpen = String(e.id) === openId
                return (
                  <TableRow
                    key={e.id}
                    className={cn("cursor-pointer", isOpen && "[&>td]:bg-active/[0.07]", e.expired && "text-muted-foreground")}
                    data-state={isOpen ? "selected" : undefined}
                    onClick={() => open(String(e.id))}
                  >
                    <TableCell className="max-w-0">
                      <span className="flex min-w-0 items-center gap-2">
                        <KindIcon kind={e.kind} />
                        <button
                          type="button"
                          className={cn("truncate font-mono text-[13px] font-semibold outline-none focus-visible:underline", e.expired && "line-through")}
                          title={e.display !== e.value ? e.value : undefined}
                          onClick={(ev) => {
                            ev.stopPropagation()
                            open(String(e.id))
                          }}
                        >
                          {e.display}
                        </button>
                        {e.source === "config" && <ConfigChip compact={!wide} />}
                      </span>
                    </TableCell>
                    <TableCell>
                      <BlockActionBadge action={e.action} />
                    </TableCell>
                    {wide && (
                      <TableCell className="max-w-0 truncate text-label" title={e.note}>
                        {e.note || <span className="text-muted-foreground">-</span>}
                      </TableCell>
                    )}
                    {wide && <TableCell className="max-w-32 truncate font-mono text-xs">{e.created_by || "-"}</TableCell>}
                    {wide && (
                      <TableCell className="font-mono text-xs whitespace-nowrap text-label" title={fmtRelative(e.created_at)}>
                        {fmtDateTime(e.created_at)}
                      </TableCell>
                    )}
                    <TableCell className="text-sm whitespace-nowrap">
                      <Expires e={e} />
                    </TableCell>
                    <TableCell className={cn("text-right tabular-nums", !e.hits && "text-muted-foreground")}>{fmtInt(e.hits)}</TableCell>
                    {wide && (
                      <TableCell className="text-sm whitespace-nowrap text-muted-foreground" title={fmtDateTime(e.last_hit_at)}>
                        {e.last_hit_at ? fmtRelative(e.last_hit_at) : "-"}
                      </TableCell>
                    )}
                  </TableRow>
                )
              })}
            </TableBody>
          </Table>
          {(pageIndex > 0 || hasNext) && (
            <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-muted-foreground">
              <span>{t("common.range", { from: first + 1, to: first + rows.length, total })}</span>
              <div className="flex items-center gap-2">
                <Button variant="outline" size="sm" disabled={pageIndex === 0} onClick={() => setPage(pageIndex - 1)}>
                  <ChevronLeftIcon /> {t("common.previous")}
                </Button>
                <Button variant="outline" size="sm" disabled={!hasNext || q.isFetchingNextPage} onClick={() => void next()}>
                  {t("common.next")} <ChevronRightIcon />

                </Button>
              </div>
            </div>
          )}
        </div>
      )}
      {adding && <BlockDialog onClose={() => setAdding(false)} />}
    </Page>
  )
}
