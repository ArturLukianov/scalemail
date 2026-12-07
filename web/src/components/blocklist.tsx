import * as React from "react"
import { Link } from "react-router"
import { ArchiveIcon, AtSignIcon, BanIcon, ChevronDownIcon, GlobeIcon, ListPlusIcon, PlusIcon } from "lucide-react"

import { useMe } from "@/api/auth"
import { conflictOf, useBlocklistAction, useBlocklistLookup } from "@/api/blocklist"
import type { BlocklistEntry, BlocklistKind, BlocklistMatchAction } from "@/api/client"
import { Chip } from "@/components/badges"
import { FormDialog, FormField } from "@/components/form-dialog"
import { useToast } from "@/components/toast"
import { Button } from "@/components/ui/button"
import { Checkbox } from "@/components/ui/checkbox"
import { Input } from "@/components/ui/input"
import { Menu, MenuContent, MenuItem, MenuLabel, MenuTrigger } from "@/components/ui/menu"
import { Textarea } from "@/components/ui/textarea"
import { errorText } from "@/lib/auth"
import { EXPIRY_OPTIONS, expiryTime, guessKind, type Expiry } from "@/lib/blocklist"
import { domainOf } from "@/lib/format"
import { cn } from "@/lib/utils"

// SECURITY: values shown here may come from a message (the sender) and are
// rendered as text only. Links carry the entry ID, a number from our API.

export function KindIcon({ kind, className }: { kind: BlocklistKind; className?: string }) {
  const Icon = kind === "address" ? AtSignIcon : GlobeIcon
  return (
    <span title={kind} className="inline-flex">
      <Icon className={cn("size-4 shrink-0 text-muted-foreground", className)} aria-label={kind} />
    </span>
  )
}

export function BlockActionBadge({ action, className }: { action: BlocklistMatchAction; className?: string }) {
  return action === "reject" ? (
    <Chip tone="red" className={className}>
      <BanIcon className="size-3" /> reject
    </Chip>
  ) : (
    <Chip tone="amber" className={className}>
      <ArchiveIcon className="size-3" /> quarantine
    </Chip>
  )
}

/** A segmented control. */
export function Segmented<T extends string>({
  label,
  value,
  options,
  onChange,
}: {
  label: string
  value: T
  options: { value: T; label: React.ReactNode }[]
  onChange: (v: T) => void
}) {
  return (
    <fieldset className="inline-flex items-center gap-1 self-start rounded-md bg-segment p-1">
      <legend className="sr-only">{label}</legend>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={o.value === value}
          onClick={() => onChange(o.value)}
          className={cn(
            "inline-flex h-8 items-center gap-1.5 rounded px-3 text-[13px] font-semibold whitespace-nowrap text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring [&_svg]:size-3.5",
            o.value === value && "bg-segment-active text-foreground shadow-sm"
          )}
        >
          {o.label}
        </button>
      ))}
    </fieldset>
  )
}

const ACTION_OPTIONS: { value: BlocklistMatchAction; label: React.ReactNode }[] = [
  { value: "reject", label: <><BanIcon /> Reject</> },
  { value: "quarantine", label: <><ArchiveIcon /> Quarantine</> },
]

export function ActionPicker({ value, onChange }: { value: BlocklistMatchAction; onChange: (v: BlocklistMatchAction) => void }) {
  return <Segmented label="Action" value={value} onChange={onChange} options={ACTION_OPTIONS} />
}

/**
 * Add one value or a pasted list. With preset (from a message) only that
 * value is offered.
 */
export function BlockDialog({
  onClose,
  preset,
}: {
  onClose: () => void
  preset?: { value: string; kind: BlocklistKind }
}) {
  const { can } = useMe()
  const admin = can("admin")
  const action = useBlocklistAction()
  const toast = useToast()
  const [mode, setMode] = React.useState<"single" | "list">("single")
  const [value, setValue] = React.useState(preset?.value ?? "")
  const [text, setText] = React.useState("")
  const [act, setAct] = React.useState<BlocklistMatchAction>("reject")
  const [note, setNote] = React.useState("")
  const [expiry, setExpiry] = React.useState<Expiry>("never")
  const [error, setError] = React.useState<string>()
  const [skipped, setSkipped] = React.useState<{ value: string; error: string }[]>([])
  const [needsForce, setNeedsForce] = React.useState(false)
  const [force, setForce] = React.useState(false)
  const busy = action.isPending
  const list = mode === "list" && !preset

  const submit = () => {
    setError(undefined)
    const common = { action: act, note: note.trim() || undefined, expires_at: expiryTime(expiry), force: force || undefined }
    if (list) {
      action.mutate(
        { kind: "bulk", body: { text, ...common } },
        {
          onSuccess: ({ bulk }) => {
            const added = bulk?.added.length ?? 0
            const rest = bulk?.skipped ?? []
            toast("success", `${added} added to the blocklist${rest.length ? `, ${rest.length} skipped` : ""}.`)
            if (!rest.length) return onClose()
            setSkipped(rest)
            setText(rest.map((s) => s.value).join("\n"))
          },
          onError: (e) => setError(errorText(e)),
        }
      )
      return
    }
    const v = value.trim()
    action.mutate(
      { kind: "add", body: { value: v, kind: preset?.kind, ...common } },
      {
        onSuccess: ({ entry }) => {
          toast("success", `${entry?.display ?? v} added to the blocklist.`)
          onClose()
        },
        onError: (e) => {
          const c = conflictOf(e)
          setNeedsForce(!!c?.needsForce)
          setError(errorText(e) + (c?.needsForce && !admin ? ". Only an administrator can block it." : ""))
        },
      }
    )
  }

  const kind = preset?.kind ?? guessKind(value)
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && onClose()}
      title={preset ? `Block ${preset.kind}` : "Add to blocklist"}
      icon={BanIcon}
      tone="red"
      submitLabel={list ? "Add all" : "Block"}
      busy={busy}
      error={error}
      canSubmit={(list ? !!text.trim() : !!value.trim()) && (!needsForce || force || !admin)}
      onSubmit={submit}
    >
      {!preset && (
        <Segmented
          label="Mode"
          value={mode}
          onChange={(m) => {
            setMode(m)
            setError(undefined)
          }}
          options={[
            { value: "single", label: <><PlusIcon /> One value</> },
            { value: "list", label: <><ListPlusIcon /> List</> },
          ]}
        />
      )}
      {list ? (
        <FormField label="Addresses and domains, one per line" htmlFor="bl-text">
          <Textarea
            id="bl-text"
            rows={8}
            className="font-mono text-xs"
            value={text}
            onChange={(e) => setText(e.target.value)}
            placeholder={"billing@invoices-secure.example\nbulk-promo.example"}
          />
        </FormField>
      ) : (
        <FormField label={preset ? (preset.kind === "address" ? "Address" : "Domain and its subdomains") : "Address or domain"} htmlFor="bl-value">
          <div className="relative">
            <span className="pointer-events-none absolute top-1/2 left-3 -translate-y-1/2">
              <KindIcon kind={kind} />
            </span>
            <Input
              id="bl-value"
              autoComplete="off"
              className="pl-9 font-mono"
              value={value}
              readOnly={!!preset}
              onChange={(e) => {
                setValue(e.target.value)
                setNeedsForce(false)
                setForce(false)
              }}
              placeholder="sender@example.com or example.com"
            />
          </div>
        </FormField>
      )}
      {skipped.length > 0 && (
        <ul className="flex max-h-36 flex-col gap-0.5 overflow-y-auto rounded-md bg-tone-orange-bg px-2.5 py-1.5 text-xs text-tone-orange" aria-label="Skipped">
          {skipped.map((s, i) => (
            <li key={i} className="break-words">
              <span className="font-mono">{s.value}</span>: {s.error}
            </li>
          ))}
        </ul>
      )}
      <FormField label="Action">
        <ActionPicker value={act} onChange={setAct} />
      </FormField>
      <div className="grid grid-cols-[1fr_auto] gap-3">
        <FormField label="Note" htmlFor="bl-note">
          <Input id="bl-note" maxLength={300} value={note} onChange={(e) => setNote(e.target.value)} />
        </FormField>
        <FormField label="Expires" htmlFor="bl-expiry">
          <ExpirySelect id="bl-expiry" value={expiry} onChange={setExpiry} />
        </FormField>
      </div>
      {(needsForce || list) && admin && (
        <div className="flex items-center gap-2 text-sm">
          <Checkbox id="bl-force" checked={force} onCheckedChange={(c) => setForce(c === true)} />
          <label htmlFor="bl-force">Block even trusted, partner and service domains</label>
        </div>
      )}
    </FormDialog>
  )
}

export function ExpirySelect({ id, value, onChange }: { id?: string; value: Expiry; onChange: (v: Expiry) => void }) {
  return (
    <select
      id={id}
      value={value}
      onChange={(e) => onChange(e.target.value as Expiry)}
      className="h-10 rounded-md border border-input bg-field px-3 text-sm text-foreground outline-none hover:border-nav-border focus-visible:border-ring focus-visible:ring-2 focus-visible:ring-ring/30"
    >
      {EXPIRY_OPTIONS.map((o) => (
        <option key={o.value} value={o.value}>
          {o.label}
        </option>
      ))}
    </select>
  )
}

/** Links to blocklist entries by ID. */
export function EntryLink({ entry, className }: { entry: Pick<BlocklistEntry, "id" | "display" | "action" | "kind">; className?: string }) {
  return (
    <Link
      to={`/policy/blocklist?id=${entry.id}`}
      title={`${entry.kind} ${entry.display}, ${entry.action}`}
      className={cn("inline-flex items-center gap-1 rounded-md bg-tone-red-bg px-2 text-xs font-medium text-tone-red hover:underline h-6", className)}
    >
      <BanIcon className="size-3" />
      Blocked {entry.kind === "domain" ? <span className="font-mono">{entry.display}</span> : null}
    </Link>
  )
}

/**
 * Beside the sender of a message: "Blocked" with a link when an entry
 * covers it, else for operators a menu to block the address or the domain.
 */
export function BlockSender({ from, envelope }: { from: string; envelope?: string }) {
  const { can } = useMe()
  const operate = can("operate")
  const candidates = React.useMemo(() => {
    const out: { value: string; kind: BlocklistKind }[] = []
    for (const a of [from, envelope ?? ""].map((s) => s.trim().toLowerCase())) {
      if (!a || a.lastIndexOf("@") <= 0) continue
      const d = domainOf(a)
      if (!out.some((c) => c.value === a)) out.push({ value: a, kind: "address" })
      if (d && !out.some((c) => c.value === d)) out.push({ value: d, kind: "domain" })
    }
    return out
  }, [from, envelope])
  const addresses = candidates.filter((c) => c.kind === "address").map((c) => c.value)
  const q = useBlocklistLookup(addresses)
  const [preset, setPreset] = React.useState<{ value: string; kind: BlocklistKind }>()

  if (!candidates.length) return null
  const entries: BlocklistEntry[] = []
  for (const it of q.data?.items ?? []) for (const e of it.entries) if (!entries.some((x) => x.id === e.id)) entries.push(e)
  if (entries.length) {
    return (
      <span className="flex flex-wrap items-center gap-1.5" data-testid="blocked">
        {entries.map((e) => (
          <EntryLink key={e.id} entry={e} />
        ))}
      </span>
    )
  }
  if (!operate || q.isPending) return null
  return (
    <>
      <Menu>
        <MenuTrigger render={<Button variant="outline" size="xs" />} aria-label="Block sender">
          <BanIcon /> Block <ChevronDownIcon className="opacity-60" />
        </MenuTrigger>
        <MenuContent align="end">
          <MenuLabel>Block sender</MenuLabel>
          {candidates.map((c) => (
            <MenuItem key={c.value} onClick={() => setPreset(c)}>
              <KindIcon kind={c.kind} />
              <span className="font-mono text-xs break-all">{c.value}</span>
            </MenuItem>
          ))}
        </MenuContent>
      </Menu>
      {preset && <BlockDialog preset={preset} onClose={() => setPreset(undefined)} />}
    </>
  )
}
