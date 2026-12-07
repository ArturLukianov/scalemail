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
import { fmtDateTime, fmtRelative } from "@/lib/format"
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

const TABS: {
  key: string
  label: string
  icon: React.ComponentType<{ className?: string }>
  fields: string[]
  count?: (c: OrgContext) => number
}[] = [
  { key: "organisation", label: "Organisation", icon: Building2Icon, fields: ["name", "domains", "notes"] },
  { key: "trusted", label: "Trusted domains", icon: ShieldCheckIcon, fields: ["trusted_domains"], count: (c) => c.trusted_domains.length },
  { key: "people", label: "People", icon: UsersIcon, fields: ["people"], count: (c) => c.people.length },
  { key: "partners", label: "Partners", icon: HandshakeIcon, fields: ["partners"], count: (c) => c.partners.length },
  { key: "services", label: "Services", icon: KeyRoundIcon, fields: ["services"], count: (c) => c.services.length },
  { key: "procedures", label: "Procedures", icon: ScrollTextIcon, fields: ["procedures"], count: (c) => c.procedures.length },
]

const crumbs = [{ label: "Overview", to: "/" }, { label: "Policy", to: "/policy" }, { label: "Company context" }]

function Header({ state, actions }: { state?: ContextState; actions?: React.ReactNode }) {
  return (
    <PageHeader
      crumbs={crumbs}
      title="Company context"
      extra={
        state &&
        (state.source === "edited" ? (
          <Chip tone="purple" title="Stored in the database; the configuration file's value is kept for a reset">
            edited in the console
          </Chip>
        ) : (
          <Chip tone="gray">from the configuration file</Chip>
        ))
      }
      description={
        <>
          Used by the heuristics and sent to the LLM backend, which may be an external service. Do not enter secrets.
          {state?.updated_at && (
            <span className="ml-1">
              Saved {fmtDateTime(state.updated_at)} ({fmtRelative(state.updated_at)}).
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

const count = (n: number, one: string, many = `${one}s`) => `${n} ${n === 1 ? one : many}`

function Counter({ value, max }: { value: string; max: number }) {
  const n = Array.from(value).length
  return <span className={cn("tabular-nums", n > max && "text-tone-red")}>{`${n} / ${max}`}</span>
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
  const tab = TABS.some((t) => t.key === params.get("tab")) ? (params.get("tab") as string) : "organisation"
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
        onSuccess: () => toast("success", "Company context saved; it applies from the next message."),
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
        onSuccess: () => toast("success", "Back to the configuration file's company context."),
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
              title={state.source === "edited" ? undefined : "The configuration file's value is in force already"}
            >
              <RotateCcwIcon /> Reset to configuration file
            </Button>
            {dirty && (
              <Button variant="ghost" size="sm" onClick={() => edit(() => state.context)} disabled={m.isPending}>
                Discard changes
              </Button>
            )}
            <Button size="sm" onClick={save} disabled={!dirty || problems.length > 0 || m.isPending}>
              <SaveIcon /> {m.isPending ? "Saving…" : "Save"}
            </Button>
          </>
        }
      />

      {err("context") && (
        <p role="alert" className="text-sm text-tone-red">
          {err("context")}
        </p>
      )}

      <div role="tablist" aria-label="Sections" className="flex w-full border-b">
        {TABS.map((t) => {
          const n = t.count?.(draft)
          const bad = [...errors.keys()].some((k) => t.fields.some((f) => k === f || k.startsWith(`${f}[`) || k.startsWith(`${f}.`)))
          return (
            <button
              key={t.key}
              type="button"
              role="tab"
              aria-selected={tab === t.key}
              onClick={() => setParam({ tab: t.key === "organisation" ? undefined : t.key })}
              className={cn(
                "-mb-px inline-flex h-11 flex-1 items-center justify-center gap-2 border-b-2 border-transparent px-3 text-sm font-semibold whitespace-nowrap text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring",
                tab === t.key && "border-[#22a34a] text-foreground"
              )}
            >
              <t.icon className="size-4" />
              {t.label}
              {n !== undefined && (
                <span className="rounded-full bg-segment px-1.5 font-mono text-[11px] font-normal text-muted-foreground">{n}</span>
              )}
              {bad && <span className="size-1.5 rounded-full bg-tone-red" aria-label="has errors" />}
            </button>
          )
        })}
      </div>

      <fieldset disabled={readOnly} className="min-w-0">
        <div hidden={tab !== "organisation"} className={cn("flex-col gap-6", tab === "organisation" && "flex")}>
          <Card>
            <CardHeader title="Organisation" icon={Building2Icon} />
            <CardContent className="flex flex-col gap-4">
              <Field label="Name" htmlFor="ctx-name" error={err("name")}>
                <Input
                  id="ctx-name"
                  value={draft.name}
                  aria-invalid={!!err("name")}
                  placeholder="Corp Test Ltd"
                  onChange={(e) => edit((d) => ({ ...d, name: e.target.value }))}
                />
              </Field>
              <Field
                label="Own domains"
                error={listErr("domains")}
                hint="Mail and web domains of the organisation. Left empty, the policy's local domains are used."
              >
                <ChipInput
                  label="Own domains"
                  values={draft.domains}
                  invalid={domainCheck}
                  max={lim.domains}
                  placeholder="corp.example, then Enter"
                  aria-invalid={!!listErr("domains")}
                  onChange={(v) => edit((d) => ({ ...d, domains: v }))}
                />
              </Field>
            </CardContent>
          </Card>
          <Card>
            <CardHeader title="Notes" icon={NotebookPenIcon}>
              <span className="text-xs text-muted-foreground">anything else the model should know</span>
            </CardHeader>
            <CardContent>
              <Field
                label="Notes"
                htmlFor="ctx-notes"
                error={err("notes")}
                hint={
                  <>
                    <Counter value={draft.notes} max={lim.notes_runes} />
                    <span className="ml-3">
                      whole context {bytes.toLocaleString()} of {lim.max_bytes.toLocaleString()} bytes
                    </span>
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
            <CardHeader title="Trusted domains" icon={ShieldCheckIcon} count={draft.trusted_domains.length}>
              <span className="text-xs text-muted-foreground">
                Mail that passes DMARC for these domains skips wording checks and the LLM.
              </span>
            </CardHeader>
            <CardContent>
              <Field label="Trusted domains" error={listErr("trusted_domains")}>
                <ChipInput
                  label="Trusted domains"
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
              title="People"
              icon={UsersIcon}
              count={draft.people.length}
              action={
                <AddButton
                  disabled={draft.people.length >= lim.people}
                  onClick={() => edit((d) => ({ ...d, people: [...d.people, { name: "", address: "", role: "" }] }))}
                >
                  Add person
                </AddButton>
              }
            >
              <span className="text-xs text-muted-foreground">names worth impersonating: executives, finance, IT</span>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {draft.people.length === 0 && <p className="text-sm text-muted-foreground">Nobody listed.</p>}
              {draft.people.map((p, i) => (
                <div key={i} className="grid grid-cols-[1fr_1fr_1fr_auto] items-start gap-2">
                  <Field label="Name" htmlFor={`ctx-person-${i}-name`} error={err(`people[${i}].name`)}>
                    <Input
                      id={`ctx-person-${i}-name`}
                      value={p.name}
                      aria-invalid={!!err(`people[${i}].name`)}
                      onChange={(e) => setAt("people", i, { name: e.target.value })}
                    />
                  </Field>
                  <Field label="Address" htmlFor={`ctx-person-${i}-address`} error={err(`people[${i}].address`)}>
                    <Input
                      id={`ctx-person-${i}-address`}
                      value={p.address}
                      className="font-mono"
                      aria-invalid={!!err(`people[${i}].address`)}
                      onChange={(e) => setAt("people", i, { address: e.target.value })}
                    />
                  </Field>
                  <Field label="Role" htmlFor={`ctx-person-${i}-role`} error={err(`people[${i}].role`)}>
                    <Input
                      id={`ctx-person-${i}-role`}
                      value={p.role}
                      onChange={(e) => setAt("people", i, { role: e.target.value })}
                    />
                  </Field>
                  <RemoveButton label={`Remove person ${i + 1}`} onClick={() => removeAt("people", i)} />
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
        <div hidden={tab !== "partners"} className={cn("flex-col gap-6", tab === "partners" && "flex")}>
          <Card>
            <CardHeader
              title="Partners"
              icon={HandshakeIcon}
              count={draft.partners.length}
              action={
                <AddButton
                  disabled={draft.partners.length >= lim.partners}
                  onClick={() => edit((d) => ({ ...d, partners: [...d.partners, { name: "", domains: [] }] }))}
                >
                  Add partner
                </AddButton>
              }
            >
              <span className="text-xs text-muted-foreground">suppliers and customers you exchange mail with</span>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {draft.partners.length === 0 && <p className="text-sm text-muted-foreground">No partners listed.</p>}
              {draft.partners.map((p, i) => (
                <div key={i} className="grid grid-cols-[1fr_2fr_auto] items-start gap-2">
                  <Field label="Name" htmlFor={`ctx-partner-${i}-name`} error={err(`partners[${i}].name`)}>
                    <Input
                      id={`ctx-partner-${i}-name`}
                      value={p.name}
                      aria-invalid={!!err(`partners[${i}].name`)}
                      onChange={(e) => setAt("partners", i, { name: e.target.value })}
                    />
                  </Field>
                  <Field label="Domains" error={listErr(`partners[${i}].domains`)}>
                    <ChipInput
                      label={`Domains of partner ${i + 1}`}
                      values={p.domains}
                      invalid={domainCheck}
                      max={lim.entry_domains}
                      placeholder="partner.example"
                      aria-invalid={!!listErr(`partners[${i}].domains`)}
                      onChange={(v) => setAt("partners", i, { domains: v })}
                    />
                  </Field>
                  <RemoveButton label={`Remove partner ${i + 1}`} onClick={() => removeAt("partners", i)} />
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
        <div hidden={tab !== "services"} className={cn("flex-col gap-6", tab === "services" && "flex")}>
          <Card>
            <CardHeader
              title="Services"
              icon={KeyRoundIcon}
              count={draft.services.length}
              action={
                <AddButton
                  disabled={draft.services.length >= lim.services}
                  onClick={() => edit((d) => ({ ...d, services: [...d.services, { name: "", domains: [], note: "" }] }))}
                >
                  Add service
                </AddButton>
              }
            >
              <span className="text-xs text-muted-foreground">
                where staff really sign in or get mail from: identity provider, webmail, HR, file sharing
              </span>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {draft.services.length === 0 && <p className="text-sm text-muted-foreground">No services listed.</p>}
              {draft.services.map((s, i) => (
                <div key={i} className="grid grid-cols-[1fr_2fr_auto] items-start gap-2 rounded-md border bg-row p-3">
                  <Field label="Name" htmlFor={`ctx-service-${i}-name`} error={err(`services[${i}].name`)}>
                    <Input
                      id={`ctx-service-${i}-name`}
                      value={s.name}
                      aria-invalid={!!err(`services[${i}].name`)}
                      onChange={(e) => setAt("services", i, { name: e.target.value })}
                    />
                  </Field>
                  <Field label="Domains" error={listErr(`services[${i}].domains`)}>
                    <ChipInput
                      label={`Domains of service ${i + 1}`}
                      values={s.domains}
                      invalid={domainCheck}
                      max={lim.entry_domains}
                      placeholder="login.corp.example"
                      aria-invalid={!!listErr(`services[${i}].domains`)}
                      onChange={(v) => setAt("services", i, { domains: v })}
                    />
                  </Field>
                  <RemoveButton label={`Remove service ${i + 1}`} onClick={() => removeAt("services", i)} />
                  <Field
                    label="Note"
                    htmlFor={`ctx-service-${i}-note`}
                    error={err(`services[${i}].note`)}
                    className="col-span-2"
                    hint={<Counter value={s.note} max={lim.note_runes} />}
                  >
                    <Input
                      id={`ctx-service-${i}-note`}
                      value={s.note}
                      placeholder="Sends password reset links from no-reply@login.corp.example"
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
              title="Procedures"
              icon={ScrollTextIcon}
              count={draft.procedures.length}
              action={
                <AddButton
                  disabled={draft.procedures.length >= lim.procedures}
                  onClick={() => edit((d) => ({ ...d, procedures: [...d.procedures, { topic: "", text: "" }] }))}
                >
                  Add procedure
                </AddButton>
              }
            >
              <span className="text-xs text-muted-foreground">
                how things are really done; the most important first (the model may get only the first ones)
              </span>
            </CardHeader>
            <CardContent className="flex flex-col gap-3">
              {draft.procedures.length === 0 && (
                <p className="text-sm text-muted-foreground">
                  None yet. Examples: password resets, payments and changes of bank details, how IT contacts staff.
                </p>
              )}
              {draft.procedures.map((p, i) => (
                <div key={i} className="grid grid-cols-[minmax(10rem,1fr)_3fr_auto] items-start gap-2">
                  <Field label="Topic" htmlFor={`ctx-proc-${i}-topic`} error={err(`procedures[${i}].topic`)}>
                    <Input
                      id={`ctx-proc-${i}-topic`}
                      value={p.topic}
                      placeholder="Password reset"
                      aria-invalid={!!err(`procedures[${i}].topic`)}
                      onChange={(e) => setAt("procedures", i, { topic: e.target.value })}
                    />
                  </Field>
                  <Field
                    label="How it is done"
                    htmlFor={`ctx-proc-${i}-text`}
                    error={err(`procedures[${i}].text`)}
                    hint={<Counter value={p.text} max={lim.procedure_runes} />}
                  >
                    <Textarea
                      id={`ctx-proc-${i}-text`}
                      value={p.text}
                      rows={3}
                      aria-invalid={!!err(`procedures[${i}].text`)}
                      placeholder="Staff reset passwords themselves at https://login.corp.example/reset. IT never asks for a password by e-mail."
                      onChange={(e) => setAt("procedures", i, { text: e.target.value })}
                    />
                  </Field>
                  <RemoveButton label={`Remove procedure ${i + 1}`} onClick={() => removeAt("procedures", i)} />
                </div>
              ))}
            </CardContent>
          </Card>
        </div>
      </fieldset>

      <Confirm
        open={confirmReset}
        onOpenChange={setConfirmReset}
        title="Reset to the configuration file?"
        confirmLabel="Reset"
        destructive
        onConfirm={reset}
      >
        The edited context is replaced by the configuration file&apos;s ({count(cfg.domains.length, "domain")},{" "}
        {count(cfg.people.length, "person", "people")}, {count(cfg.partners.length, "partner")},{" "}
        {count(cfg.services.length, "service")}, {count(cfg.procedures.length, "procedure")},{" "}
        {count(cfg.trusted_domains.length, "trusted domain")}) from the next
        message on.
        {dirty && " Unsaved changes on this page are lost."} The edited value stays in the database history.
      </Confirm>
      <Confirm
        open={blocker.state === "blocked"}
        onOpenChange={(open) => {
          if (!open && !proceeded.current && blocker.state === "blocked") blocker.reset()
          proceeded.current = false
        }}
        title="Leave without saving?"
        confirmLabel="Leave"
        destructive
        onConfirm={() => {
          proceeded.current = true
          blocker.proceed?.()
        }}
      >
        The changes to the company context on this page are not saved.
      </Confirm>
    </Page>
  )
}
