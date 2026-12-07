import * as React from "react"
import { useBlocker } from "react-router"
import {
  Building2Icon,
  HandshakeIcon,
  KeyRoundIcon,
  NotebookPenIcon,
  PlusIcon,
  RotateCcwIcon,
  SaveIcon,
  ScrollTextIcon,
  ShieldCheckIcon,
  Trash2Icon,
  UsersIcon,
} from "lucide-react"
import { useTranslation } from "react-i18next"

import { useMe } from "@/api/auth"
import { ApiError, type ContextState } from "@/api/client"
import { useContextMutation, useOrgContext } from "@/api/hooks"
import { Chip } from "@/components/badges"
import { ChipInput } from "@/components/chip-input"
import { Confirm } from "@/components/confirm"
import { Page, PageHeader } from "@/components/page"
import { ErrorState, LoadingBlock } from "@/components/states"
import { useToast } from "@/components/toast"
import { useParam } from "@/hooks/use-param"
import { Button } from "@/components/ui/button"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { Input } from "@/components/ui/input"
import { Textarea } from "@/components/ui/textarea"
import { fmtDateTime, fmtInt, fmtRelative } from "@/lib/format"

import {
  clean,
  domainProblem,
  prune,
  sameContext,
  validate,
  type OrgContext,
  type Problem,
} from "@/lib/org-context"
import { cn } from "@/lib/utils"

type TabKey = "organisation" | "trusted" | "people" | "partners" | "services" | "procedures"

const TABS: {
  key: TabKey
  icon: React.ComponentType<{ className?: string }>
  fields: string[]
  count?: (c: OrgContext) => number
}[] = [
  { key: "organisation", icon: Building2Icon, fields: ["name", "domains", "notes"] },
  { key: "trusted", icon: ShieldCheckIcon, fields: ["trusted_domains"], count: (c) => c.trusted_domains.length },
  { key: "people", icon: UsersIcon, fields: ["people"], count: (c) => c.people.length },
  { key: "partners", icon: HandshakeIcon, fields: ["partners"], count: (c) => c.partners.length },
  { key: "services", icon: KeyRoundIcon, fields: ["services"], count: (c) => c.services.length },
  { key: "procedures", icon: ScrollTextIcon, fields: ["procedures"], count: (c) => c.procedures.length },
]

function Header({ state, actions }: { state?: ContextState; actions?: React.ReactNode }) {
  const { t } = useTranslation()
  return (
    <PageHeader
      crumbs={[{ label: t("nav.overview"), to: "/" }, { label: t("nav.policy"), to: "/policy" }, { label: t("nav.companyContext") }]}
      title={t("context.title")}
      extra={
        state &&
        (state.source === "edited" ? (
          <Chip tone="purple" title={t("context.editedTitle")}>
            {t("context.edited")}
          </Chip>
        ) : (
          <Chip tone="gray">{t("context.fromConfig")}</Chip>
        ))
      }
      description={
        <>
          {t("context.description")}
          {state?.updated_at && (
            <span className="ml-1">
              {t("context.saved", { date: fmtDateTime(state.updated_at), relative: fmtRelative(state.updated_at) })}
            </span>
          )}
        </>
      }
      actions={actions}
    />
  )
}

export function ContextPage() {
  const q = useOrgContext()
  if (q.isPending)
    return (
      <Page>
        <Header />
        <LoadingBlock className="h-24" />
        <div className="grid gap-6 xl:grid-cols-2">
          <LoadingBlock className="h-56" />
          <LoadingBlock className="h-56" />
        </div>
      </Page>
    )
  if (q.isError)
    return (
      <Page>
        <Header />
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </Page>
    )
  // A new server state (after a save or a reset) starts a fresh draft.
  const s = q.data
  return <Editor key={`${s.source}/${s.revision}/${s.updated_at ?? ""}`} state={s} />
}

/** Label, control, and the error or hint under it. */
function Field({
  label,
  htmlFor,
  error,
  hint,
  className,
  children,
}: {
  label: string
  htmlFor?: string
  error?: string
  hint?: React.ReactNode
  className?: string
  children: React.ReactNode
}) {
  return (
    <div className={cn("flex min-w-0 flex-col gap-1.5", className)}>
      <label htmlFor={htmlFor} className="text-xs font-medium text-label">
        {label}
      </label>
      {children}
      {error ? (
        <p role="alert" className="text-xs break-words text-tone-red">
          {error}
        </p>
      ) : (
        hint && <p className="text-xs text-muted-foreground">{hint}</p>
      )}
    </div>
  )
}

function Counter({ value, max }: { value: string; max: number }) {
  const n = Array.from(value).length
  return <span className={cn("tabular-nums", n > max && "text-tone-red")}>{`${fmtInt(n)} / ${fmtInt(max)}`}</span>
}

function RemoveButton({ label, onClick }: { label: string; onClick: () => void }) {
  return (
    <Button variant="ghost" size="icon-sm" aria-label={label} title={label} onClick={onClick} className="mt-6">
      <Trash2Icon />
    </Button>
  )
}

function AddButton({ children, onClick, disabled }: { children: React.ReactNode; onClick: () => void; disabled?: boolean }) {
  return (
    <Button variant="outline" size="xs" onClick={onClick} disabled={disabled}>
      <PlusIcon /> {children}
    </Button>
  )
}

function Editor({ state }: { state: ContextState }) {
  const { t } = useTranslation()
  const lim = state.limits
  const [draft, setDraft] = React.useState<OrgContext>(state.context)
  const [serverProblems, setServerProblems] = React.useState<Problem[]>([])
  const [confirmReset, setConfirmReset] = React.useState(false)
  const m = useContextMutation()
  const toast = useToast()
  // Observers see the context; the server refuses their changes anyway.
  const readOnly = !useMe().can("operate")

  const problems = React.useMemo(() => validate(draft, lim), [draft, lim])
  const dirty = !sameContext(draft, state.context)
  const errors = React.useMemo(() => {
    const byField = new Map<string, string>()
    for (const p of [...problems, ...serverProblems]) if (!byField.has(p.field)) byField.set(p.field, p.message)
    return byField
  }, [problems, serverProblems])
  const err = (f: string) => errors.get(f)
  const [params, setParam] = useParam()
  const tab = TABS.some((x) => x.key === params.get("tab")) ? (params.get("tab") as TabKey) : "organisation"
  // Errors of a list's entries ("domains[2]") shown under the list.
  const listErr = (f: string) =>
    [...errors].filter(([k]) => k === f || k.startsWith(`${f}[`)).map(([, v]) => v).join("; ") || undefined
  const bytes = new TextEncoder().encode(JSON.stringify(prune(draft))).length

  const edit = (fn: (d: OrgContext) => OrgContext) => {
    setServerProblems([])
    setDraft((d) => fn(d))
  }
  const setAt = <K extends "people" | "partners" | "services" | "procedures">(
    key: K,
    i: number,
    patch: Partial<OrgContext[K][number]>
  ) => edit((d) => ({ ...d, [key]: d[key].map((x, j) => (j === i ? { ...x, ...patch } : x)) }))
  const removeAt = (key: "people" | "partners" | "services" | "procedures", i: number) =>
    edit((d) => ({ ...d, [key]: d[key].filter((_, j) => j !== i) }))

  // Leaving with unsaved changes: in-app navigation asks, closing the tab warns.
  const blocker = useBlocker(({ currentLocation, nextLocation }) => dirty && currentLocation.pathname !== nextLocation.pathname)
  const proceeded = React.useRef(false)
  React.useEffect(() => {
    if (!dirty) return
    const warn = (e: BeforeUnloadEvent) => e.preventDefault()
    window.addEventListener("beforeunload", warn)
    return () => window.removeEventListener("beforeunload", warn)
  }, [dirty])

  const save = () =>
    m.mutate(
      { kind: "save", value: clean(draft) },
      {
        onSuccess: () => toast("success", t("context.savedToast")),
        onError: (e) => {
          if (e instanceof ApiError && e.problems.length) setServerProblems(e.problems)
          toast("error", e instanceof Error ? e.message : String(e))
        },
      }
    )
  const reset = () =>
    m.mutate(
      { kind: "reset" },
      {
        onSuccess: () => toast("success", t("context.resetToast")),
        onError: (e) => toast("error", e instanceof Error ? e.message : String(e)),
      }
    )

  const cfg = state.config
  const domainCheck = (d: string) => domainProblem(d, lim.domain_bytes)

  return (
    <Page>
      <Header
        state={state}
        actions={
          readOnly ? undefined : <>
            <Button
              variant="outline"
              size="sm"
              disabled={state.source !== "edited" || m.isPending}
              onClick={() => setConfirmReset(true)}
              title={state.source === "edited" ? undefined : t("context.configInForce")}
            >
              <RotateCcwIcon /> {t("context.resetToConfig")}
            </Button>
            {dirty && (
              <Button variant="ghost" size="sm" onClick={() => edit(() => state.context)} disabled={m.isPending}>
                {t("context.discard")}
              </Button>
            )}
            <Button size="sm" onClick={save} disabled={!dirty || problems.length > 0 || m.isPending}>
              <SaveIcon /> {m.isPending ? t("common.saving") : t("common.save")}
            </Button>
          </>
        }
      />

      {err("context") && (
        <p role="alert" className="text-sm text-tone-red">
          {err("context")}
        </p>
      )}

      <div role="tablist" aria-label={t("context.sections")} className="flex w-full border-b">
        {TABS.map((x) => {
          const n = x.count?.(draft)
          const bad = [...errors.keys()].some((k) => x.fields.some((f) => k === f || k.startsWith(`${f}[`) || k.startsWith(`${f}.`)))
          const label = t(`context.tabs.${x.key}`)
          return (
            <button
              key={x.key}
              type="button"
              role="tab"
              aria-selected={tab === x.key}
              title={label}
              onClick={() => setParam({ tab: x.key === "organisation" ? undefined : x.key })}
              className={cn(
                "-mb-px inline-flex h-11 min-w-0 flex-auto items-center justify-center gap-2 border-b-2 border-transparent px-3 text-sm font-semibold whitespace-nowrap text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring",
                tab === x.key && "border-[#22a34a] text-foreground"
              )}
            >
              <x.icon className="size-4 shrink-0" />
              <span className="min-w-0 truncate">{label}</span>
              {n !== undefined && (
                <span className="shrink-0 rounded-full bg-segment px-1.5 font-mono text-[11px] font-normal text-muted-foreground">
                  {n}
                </span>
              )}
              {bad && <span className="size-1.5 shrink-0 rounded-full bg-tone-red" aria-label={t("context.hasErrors")} />}
            </button>
          )
        })}
      </div>

      <fieldset disabled={readOnly} className="min-w-0">
        <div hidden={tab !== "organisation"} className={cn("flex-col gap-6", tab === "organisation" && "flex")}>
          <Card>
            <CardHeader title={t("context.organisation")} icon={Building2Icon} />
            <CardContent className="flex flex-col gap-4">
              <Field label={t("context.name")} htmlFor="ctx-name" error={err("name")}>
                <Input
                  id="ctx-name"
                  value={draft.name}
                  aria-invalid={!!err("name")}
                  placeholder={t("context.namePlaceholder")}
                  onChange={(e) => edit((d) => ({ ...d, name: e.target.value }))}
                />
              </Field>
              <Field label={t("context.ownDomains")} error={listErr("domains")} hint={t("context.ownDomainsHint")}>
                <ChipInput
                  label={t("context.ownDomains")}
                  values={draft.domains}
                  invalid={domainCheck}
                  max={lim.domains}
                  placeholder={t("context.ownDomainsPlaceholder")}
                  aria-invalid={!!listErr("domains")}
                  onChange={(v) => edit((d) => ({ ...d, domains: v }))}
                />
              </Field>
            </CardContent>
          </Card>
          <Card>
            <CardHeader title={t("context.notes")} icon={NotebookPenIcon}>
              <span className="text-xs text-muted-foreground">{t("context.notesSub")}</span>
            </CardHeader>
            <CardContent>
              <Field
                label={t("context.notes")}
                htmlFor="ctx-notes"
                error={err("notes")}
                hint={
                  <>
                    <Counter value={draft.notes} max={lim.notes_runes} />
                    <span className="ml-3">{t("context.wholeContext", { bytes, max: lim.max_bytes })}</span>
                  </>
                }
              >
                <Textarea
                  id="ctx-notes"
                  value={draft.notes}
                  rows={3}
                  aria-invalid={!!err("notes")}
                  onChange={(e) => edit((d) => ({ ...d, notes: e.target.value }))}
                />
              </Field>
            </CardContent>
          </Card>
        </div>
        <div hidden={tab !== "trusted"} className={cn("flex-col gap-6", tab === "trusted" && "flex")}>
          <Card>
            <CardHeader title={t("context.trusted")} icon={ShieldCheckIcon} count={draft.trusted_domains.length}>
              <span className="text-xs text-muted-foreground">{t("context.trustedSub")}</span>
            </CardHeader>
            <CardContent>
              <Field label={t("context.trusted")} error={listErr("trusted_domains")}>
                <ChipInput
                  label={t("context.trusted")}
                  values={draft.trusted_domains}
                  invalid={domainCheck}
                  max={lim.trusted_domains}
                  placeholder="payroll.example"
                  aria-invalid={!!listErr("trusted_domains")}
                  onChange={(v) => edit((d) => ({ ...d, trusted_domains: v }))}
                />
              </Field>
            </CardContent>
          </Card>
        </div>
        <div hidden={tab !== "people"} className={cn("flex-col gap-6", tab === "people" && "flex")}>
          <Card>
            <CardHeader
              title={t("context.people")}
              icon={UsersIcon}
              count={draft.people.length}
              action={
                <AddButton
                  disabled={draft.people.length >= lim.people}
                  onClick={() => edit((d) => ({ ...d, people: [...d.people, { name: "", address: "", role: "" }] }))}
                >
                  {t("context.addPerson")}
                </AddButton>
              }
            >
              <span className="text-xs text-muted-foreground">{t("context.peopleSub")}</span>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {draft.people.length === 0 && <p className="text-sm text-muted-foreground">{t("context.nobody")}</p>}
              {draft.people.map((p, i) => (
                <div key={i} className="grid grid-cols-[1fr_1fr_1fr_auto] items-start gap-2">
                  <Field label={t("context.personName")} htmlFor={`ctx-person-${i}-name`} error={err(`people[${i}].name`)}>
                    <Input
                      id={`ctx-person-${i}-name`}
                      value={p.name}
                      aria-invalid={!!err(`people[${i}].name`)}
                      onChange={(e) => setAt("people", i, { name: e.target.value })}
                    />
                  </Field>
                  <Field label={t("context.address")} htmlFor={`ctx-person-${i}-address`} error={err(`people[${i}].address`)}>
                    <Input
                      id={`ctx-person-${i}-address`}
                      value={p.address}
                      className="font-mono"
                      aria-invalid={!!err(`people[${i}].address`)}
                      onChange={(e) => setAt("people", i, { address: e.target.value })}
                    />
                  </Field>
                  <Field label={t("context.role")} htmlFor={`ctx-person-${i}-role`} error={err(`people[${i}].role`)}>
                    <Input
                      id={`ctx-person-${i}-role`}
                      value={p.role}
                      onChange={(e) => setAt("people", i, { role: e.target.value })}
                    />
                  </Field>
                  <RemoveButton label={t("context.removePerson", { n: i + 1 })} onClick={() => removeAt("people", i)} />
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
        <div hidden={tab !== "partners"} className={cn("flex-col gap-6", tab === "partners" && "flex")}>
          <Card>
            <CardHeader
              title={t("context.partners")}
              icon={HandshakeIcon}
              count={draft.partners.length}
              action={
                <AddButton
                  disabled={draft.partners.length >= lim.partners}
                  onClick={() => edit((d) => ({ ...d, partners: [...d.partners, { name: "", domains: [] }] }))}
                >
                  {t("context.addPartner")}
                </AddButton>
              }
            >
              <span className="text-xs text-muted-foreground">{t("context.partnersSub")}</span>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {draft.partners.length === 0 && <p className="text-sm text-muted-foreground">{t("context.noPartners")}</p>}
              {draft.partners.map((p, i) => (
                <div key={i} className="grid grid-cols-[1fr_2fr_auto] items-start gap-2">
                  <Field label={t("context.name")} htmlFor={`ctx-partner-${i}-name`} error={err(`partners[${i}].name`)}>
                    <Input
                      id={`ctx-partner-${i}-name`}
                      value={p.name}
                      aria-invalid={!!err(`partners[${i}].name`)}
                      onChange={(e) => setAt("partners", i, { name: e.target.value })}
                    />
                  </Field>
                  <Field label={t("context.domains")} error={listErr(`partners[${i}].domains`)}>
                    <ChipInput
                      label={t("context.partnerDomains", { n: i + 1 })}
                      values={p.domains}
                      invalid={domainCheck}
                      max={lim.entry_domains}
                      placeholder="partner.example"
                      aria-invalid={!!listErr(`partners[${i}].domains`)}
                      onChange={(v) => setAt("partners", i, { domains: v })}
                    />
                  </Field>
                  <RemoveButton label={t("context.removePartner", { n: i + 1 })} onClick={() => removeAt("partners", i)} />
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
        <div hidden={tab !== "services"} className={cn("flex-col gap-6", tab === "services" && "flex")}>
          <Card>
            <CardHeader
              title={t("context.services")}
              icon={KeyRoundIcon}
              count={draft.services.length}
              action={
                <AddButton
                  disabled={draft.services.length >= lim.services}
                  onClick={() => edit((d) => ({ ...d, services: [...d.services, { name: "", domains: [], note: "" }] }))}
                >
                  {t("context.addService")}
                </AddButton>
              }
            >
              <span className="text-xs text-muted-foreground">{t("context.servicesSub")}</span>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {draft.services.length === 0 && <p className="text-sm text-muted-foreground">{t("context.noServices")}</p>}
              {draft.services.map((s, i) => (
                <div key={i} className="grid grid-cols-[1fr_2fr_auto] items-start gap-2 rounded-md border bg-row p-3">
                  <Field label={t("context.name")} htmlFor={`ctx-service-${i}-name`} error={err(`services[${i}].name`)}>
                    <Input
                      id={`ctx-service-${i}-name`}
                      value={s.name}
                      aria-invalid={!!err(`services[${i}].name`)}
                      onChange={(e) => setAt("services", i, { name: e.target.value })}
                    />
                  </Field>
                  <Field label={t("context.domains")} error={listErr(`services[${i}].domains`)}>
                    <ChipInput
                      label={t("context.serviceDomains", { n: i + 1 })}
                      values={s.domains}
                      invalid={domainCheck}
                      max={lim.entry_domains}
                      placeholder="login.corp.example"
                      aria-invalid={!!listErr(`services[${i}].domains`)}
                      onChange={(v) => setAt("services", i, { domains: v })}
                    />
                  </Field>
                  <RemoveButton label={t("context.removeService", { n: i + 1 })} onClick={() => removeAt("services", i)} />
                  <Field
                    label={t("context.note")}
                    htmlFor={`ctx-service-${i}-note`}
                    error={err(`services[${i}].note`)}
                    className="col-span-2"
                    hint={<Counter value={s.note} max={lim.note_runes} />}
                  >
                    <Input
                      id={`ctx-service-${i}-note`}
                      value={s.note}
                      placeholder={t("context.notePlaceholder")}
                      onChange={(e) => setAt("services", i, { note: e.target.value })}
                    />
                  </Field>
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
        <div hidden={tab !== "procedures"} className={cn("flex-col gap-6", tab === "procedures" && "flex")}>
          <Card>
            <CardHeader
              title={t("context.procedures")}
              icon={ScrollTextIcon}
              count={draft.procedures.length}
              action={
                <AddButton
                  disabled={draft.procedures.length >= lim.procedures}
                  onClick={() => edit((d) => ({ ...d, procedures: [...d.procedures, { topic: "", text: "" }] }))}
                >
                  {t("context.addProcedure")}
                </AddButton>
              }
            >
              <span className="text-xs text-muted-foreground">{t("context.proceduresSub")}</span>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {draft.procedures.length === 0 && <p className="text-sm text-muted-foreground">{t("context.noProcedures")}</p>}
              {draft.procedures.map((p, i) => (
                <div key={i} className="grid grid-cols-[minmax(10rem,1fr)_3fr_auto] items-start gap-2">
                  <Field label={t("context.topic")} htmlFor={`ctx-proc-${i}-topic`} error={err(`procedures[${i}].topic`)}>
                    <Input
                      id={`ctx-proc-${i}-topic`}
                      value={p.topic}
                      placeholder={t("context.topicPlaceholder")}
                      aria-invalid={!!err(`procedures[${i}].topic`)}
                      onChange={(e) => setAt("procedures", i, { topic: e.target.value })}
                    />
                  </Field>
                  <Field
                    label={t("context.howDone")}
                    htmlFor={`ctx-proc-${i}-text`}
                    error={err(`procedures[${i}].text`)}
                    hint={<Counter value={p.text} max={lim.procedure_runes} />}
                  >
                    <Textarea
                      id={`ctx-proc-${i}-text`}
                      value={p.text}
                      rows={3}
                      aria-invalid={!!err(`procedures[${i}].text`)}
                      placeholder={t("context.howDonePlaceholder")}
                      onChange={(e) => setAt("procedures", i, { text: e.target.value })}
                    />
                  </Field>
                  <RemoveButton label={t("context.removeProcedure", { n: i + 1 })} onClick={() => removeAt("procedures", i)} />
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
      </fieldset>

      <Confirm
        open={confirmReset}
        onOpenChange={setConfirmReset}
        title={t("context.resetTitle")}
        confirmLabel={t("common.reset")}
        destructive
        onConfirm={reset}
      >
        {[
          t("context.resetText", {
            summary: [
              t("context.n.domains", { count: cfg.domains.length }),
              t("context.n.people", { count: cfg.people.length }),
              t("context.n.partners", { count: cfg.partners.length }),
              t("context.n.services", { count: cfg.services.length }),
              t("context.n.procedures", { count: cfg.procedures.length }),
              t("context.n.trusted", { count: cfg.trusted_domains.length }),
            ].join(", "),
          }),
          dirty && t("context.resetUnsaved"),
          t("context.resetHistory"),
        ]
          .filter(Boolean)
          .join(" ")}
      </Confirm>
      <Confirm
        open={blocker.state === "blocked"}
        onOpenChange={(open) => {
          if (!open && !proceeded.current && blocker.state === "blocked") blocker.reset()
          proceeded.current = false
        }}
        title={t("context.leaveTitle")}
        confirmLabel={t("context.leave")}
        destructive
        onConfirm={() => {
          proceeded.current = true
          blocker.proceed?.()
        }}
      >
        {t("context.leaveText")}
      </Confirm>
    </Page>
  )
}
