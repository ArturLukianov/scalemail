import * as React from "react"
import { useQueryClient } from "@tanstack/react-query"
import { CheckIcon, ChevronDownIcon, ListFilterIcon, RotateCcwIcon, RotateCwIcon, SearchIcon, XIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import {
  Menu,
  MenuContent,
  MenuLabel,
  MenuRadioGroup,
  MenuRadioItem,
  MenuTrigger,
  Popover,
  PopoverContent,
  PopoverTrigger,
} from "@/components/ui/menu"
import { cn } from "@/lib/utils"

// The list toolbar: a search field, one "facet" button per filter that
// shows its value once set (violet = a filter is active), and a reset.
// Filter state lives in the URL search parameters.

/** A text field that commits after the user pauses typing. */
export function SearchInput({
  value,
  onCommit,
  placeholder,
  label,
  className,
}: {
  value: string
  onCommit: (v: string) => void
  placeholder: string
  label: string
  className?: string
}) {
  const { t } = useTranslation()
  const [v, setV] = React.useState(value)
  // Follow changes from outside (reset, back/forward) without an effect.
  const [prev, setPrev] = React.useState(value)
  if (value !== prev) {
    setPrev(value)
    setV(value)
  }
  React.useEffect(() => {
    if (v === value) return
    const t = window.setTimeout(() => onCommit(v), 300)
    return () => window.clearTimeout(t)
  }, [v, value, onCommit])
  return (
    <div className={cn("relative w-full max-w-md min-w-56 flex-1", className)}>
      <SearchIcon className="pointer-events-none absolute top-1/2 left-3 size-4 -translate-y-1/2 text-muted-foreground" />
      <Input
        value={v}
        onChange={(e) => setV(e.target.value)}
        placeholder={placeholder}
        aria-label={label}
        className="pr-9 pl-9"
      />
      {v && (
        <button
          type="button"
          onClick={() => {
            setV("")
            onCommit("")
          }}
          className="absolute top-1/2 right-2.5 -translate-y-1/2 rounded p-0.5 text-muted-foreground hover:text-foreground"
          aria-label={t("filters.clearSearch")}
        >
          <XIcon className="size-4" />
        </button>
      )}
    </div>
  )
}

const facetClass = (active: boolean) =>
  cn(
    "inline-flex h-10 items-center gap-2 rounded-md border px-3 text-sm whitespace-nowrap @max-4xl:h-9 @max-4xl:gap-1.5 @max-4xl:px-2.5 transition-colors outline-none focus-visible:ring-2 focus-visible:ring-ring aria-expanded:bg-accent",
    active
      ? "border-active/60 bg-active/10 text-foreground hover:bg-active/15"
      : "border-dashed border-nav-border text-muted-foreground hover:bg-accent hover:text-foreground"
  )

function FacetLabel({ label, value }: { label: string; value?: React.ReactNode }) {
  return (
    <>
      <ListFilterIcon className={cn("size-4", value !== undefined ? "text-active" : "")} />
      <span className="whitespace-nowrap">{label}</span>
      {value !== undefined && (
        <>
          <span className="h-4 w-px bg-border" />
          <span className="max-w-40 truncate rounded bg-active/15 px-1.5 py-0.5 text-xs font-medium text-active">
            {value}
          </span>
        </>
      )}
      <ChevronDownIcon className="size-3.5 opacity-60 @max-4xl:hidden" />
    </>
  )
}

export interface FacetOption {
  value: string
  label: React.ReactNode
}

/** A filter with a fixed set of values, chosen from a menu. */
export function FacetMenu({
  label,
  value,
  options,
  onChange,
  required,
}: {
  label: string
  value: string | undefined
  options: FacetOption[]
  onChange: (v: string | undefined) => void
  /** Always has a value: no "Any" entry. */
  required?: boolean
}) {
  const { t, i18n } = useTranslation()
  const current = options.find((o) => o.value === value)
  return (
    <Menu>
      <MenuTrigger
        className={facetClass(value !== undefined)}
        aria-label={t("filters.filterBy", { label: label.toLocaleLowerCase(i18n.language) })}
      >
        <FacetLabel label={label} value={current ? current.label : undefined} />
      </MenuTrigger>
      <MenuContent>
        <MenuLabel>{label}</MenuLabel>
        <MenuRadioGroup value={value ?? ""} onValueChange={(v) => onChange(v ? String(v) : undefined)}>
          {!required && <MenuRadioItem value="">{t("common.any")}</MenuRadioItem>}
          {options.map((o) => (
            <MenuRadioItem key={o.value} value={o.value}>
              {o.label}
            </MenuRadioItem>
          ))}
        </MenuRadioGroup>
      </MenuContent>
    </Menu>
  )
}

/** A filter with a free value (rule ID, minimum score), with optional suggestions. */
export function FacetInput({
  label,
  value,
  onChange,
  placeholder,
  normalize = (v) => v.trim(),
  validate = () => true,
  suggestions = [],
  inputMode,
  mono,
}: {
  label: string
  value: string | undefined
  onChange: (v: string | undefined) => void
  placeholder: string
  normalize?: (v: string) => string
  validate?: (v: string) => boolean
  suggestions?: { value: string; hint?: React.ReactNode }[]
  inputMode?: React.HTMLAttributes<HTMLInputElement>["inputMode"]
  mono?: boolean
}) {
  const { t, i18n } = useTranslation()
  const [open, setOpen] = React.useState(false)
  const [draft, setDraft] = React.useState(value ?? "")
  const n = normalize(draft)
  const valid = n === "" || validate(n)
  const shown = suggestions.filter((s) => !n || s.value.toLowerCase().includes(n.toLowerCase())).slice(0, 8)
  const apply = (v: string) => {
    onChange(v === "" ? undefined : v)
    setOpen(false)
  }
  return (
    <Popover
      open={open}
      onOpenChange={(o) => {
        setOpen(o)
        if (o) setDraft(value ?? "")
      }}
    >
      <PopoverTrigger
        className={facetClass(value !== undefined)}
        aria-label={t("filters.filterBy", { label: label.toLocaleLowerCase(i18n.language) })}
      >
        <FacetLabel label={label} value={value} />
      </PopoverTrigger>
      <PopoverContent className="w-72">
        <form
          className="flex flex-col gap-2"
          onSubmit={(e) => {
            e.preventDefault()
            if (valid) apply(n)
          }}
        >
          <label className="text-[11px] font-medium tracking-wide text-muted-foreground uppercase">{label}</label>
          <Input
            value={draft}
            onChange={(e) => setDraft(e.target.value)}
            placeholder={placeholder}
            inputMode={inputMode}
            aria-invalid={!valid}
            className={cn("h-9", mono && "font-mono", !valid && "border-tone-red")}
          />
          {shown.length > 0 && (
            <ul className="-mx-1 flex max-h-56 flex-col overflow-y-auto">
              {shown.map((s) => (
                <li key={s.value}>
                  <button
                    type="button"
                    onClick={() => apply(s.value)}
                    className="flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-sm hover:bg-accent"
                  >
                    <CheckIcon className={cn("size-4 text-active", s.value !== value && "invisible")} />
                    <span className={cn("min-w-0 flex-1 truncate", mono && "font-mono text-xs")}>{s.value}</span>
                    {s.hint && <span className="text-xs text-muted-foreground">{s.hint}</span>}
                  </button>
                </li>
              ))}
            </ul>
          )}
          <div className="flex justify-end gap-2 pt-1">
            {value !== undefined && (
              <Button type="button" variant="ghost" size="xs" onClick={() => apply("")}>
                {t("common.clear")}
              </Button>
            )}
            <Button type="submit" size="xs" disabled={!valid}>
              {t("common.apply")}
            </Button>
          </div>
        </form>
      </PopoverContent>
    </Popover>
  )
}

export function ResetFilters({ count, onReset }: { count: number; onReset: () => void }) {
  const { t } = useTranslation()
  if (!count) return null
  return (
    <Button variant="ghost" onClick={onReset} className="text-muted-foreground">
      <RotateCcwIcon /> {t("common.reset")}
      <span className="rounded-full bg-active/15 px-1.5 text-xs font-semibold text-active tabular-nums">{count}</span>
    </Button>
  )
}

/** The toolbar row itself. */
/**
 * Search, facets and actions. Wide: one row. Narrow (beside a side panel):
 * search with the actions on the first row, the facets and reset below.
 */
export function FilterBar({
  search,
  children,
  end,
}: {
  search: React.ReactNode
  children?: React.ReactNode
  end?: React.ReactNode
}) {
  return (
    <div className="@container">
      <div className="flex flex-wrap items-center gap-2">
        <div className="flex min-w-0 flex-1 @4xl:w-80 @4xl:flex-none">{search}</div>
        <div className="order-last flex w-full flex-wrap items-center gap-2 empty:hidden @4xl:order-none @4xl:w-auto">
          {children}
        </div>
        {end && <div className="ml-auto flex items-center gap-2">{end}</div>}
      </div>
    </div>
  )
}

export function RefreshButton({ keys }: { keys: string[][] }) {
  const { t } = useTranslation()
  const qc = useQueryClient()
  return (
    <Button
      variant="outline"
      size="icon"
      title={t("common.refresh")}
      aria-label={t("common.refresh")}

      onClick={() => keys.forEach((k) => void qc.invalidateQueries({ queryKey: k }))}
    >
      <RotateCwIcon />
    </Button>
  )
}

