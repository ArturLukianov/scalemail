import * as React from "react"
import { useSearchParams } from "react-router"
import { XIcon } from "lucide-react"

import { DISPOSITIONS, type Direction, type Disposition, type MessageQuery } from "@/api/client"
import { MessagesTable } from "@/components/messages-table"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select"

const ANY = "any"

function FilterSelect({
  value,
  onChange,
  label,
  options,
}: {
  value: string | undefined
  onChange: (v: string | undefined) => void
  label: string
  options: string[]
}) {
  const items = [{ value: ANY, label: `Any ${label}` }, ...options.map((o) => ({ value: o, label: o }))]
  return (
    <Select
      items={items}
      value={value ?? ANY}
      onValueChange={(v) => onChange(!v || v === ANY ? undefined : String(v))}
    >
      <SelectTrigger size="sm" className="w-40" aria-label={label}>
        <SelectValue />
      </SelectTrigger>
      <SelectContent>
        {items.map((it) => (
          <SelectItem key={it.value} value={it.value}>
            {it.label}
          </SelectItem>
        ))}
      </SelectContent>
    </Select>
  )
}

/** Reads the list filter from the URL so that links (a rule's messages) and reloads keep it. */
function useMessageFilter() {
  const [params, setParams] = useSearchParams()
  const filter: Omit<MessageQuery, "cursor" | "limit"> = {}
  const disp = params.get("disposition")
  if (disp && (DISPOSITIONS as string[]).includes(disp)) filter.disposition = disp as Disposition
  const dir = params.get("direction")
  if (dir === "inbound" || dir === "outbound") filter.direction = dir as Direction
  const rule = params.get("rule")
  if (rule) filter.rule = rule
  const q = params.get("q")
  if (q) filter.q = q
  const min = params.get("min_score")
  if (min && /^-?\d+$/.test(min)) filter.min_score = Number(min)

  const set = React.useCallback(
    (key: string, value: string | undefined) => {
      setParams(
        (p) => {
          const n = new URLSearchParams(p)
          if (value === undefined || value === "") n.delete(key)
          else n.set(key, value)
          return n
        },
        { replace: true }
      )
    },
    [setParams]
  )
  return { filter, params, set, clear: () => setParams({}, { replace: true }) }
}

/** A text field that writes to the URL after the user pauses typing. */
function DebouncedInput({
  value,
  onCommit,
  ...props
}: { value: string; onCommit: (v: string) => void } & Omit<React.ComponentProps<typeof Input>, "value" | "onChange">) {
  const [v, setV] = React.useState(value)
  // Follow changes from outside (Clear, back/forward) without an effect.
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
  return <Input value={v} onChange={(e) => setV(e.target.value)} {...props} />
}

export function MessagesPage() {
  const { filter, params, set, clear } = useMessageFilter()
  const commitQ = React.useCallback((v: string) => set("q", v.trim() || undefined), [set])
  const commitRule = React.useCallback((v: string) => set("rule", v.trim().toUpperCase() || undefined), [set])
  const commitMin = React.useCallback(
    (v: string) => set("min_score", /^-?\d+$/.test(v.trim()) ? v.trim() : undefined),
    [set]
  )
  const active = [...params.keys()].length > 0

  return (
    <div className="flex flex-col gap-3">
      <div className="flex flex-wrap items-center gap-2">
        <DebouncedInput
          value={params.get("q") ?? ""}
          onCommit={commitQ}
          placeholder="Sender, recipient or subject"
          aria-label="Search"
          className="h-7 w-64 text-xs"
        />
        <FilterSelect
          label="disposition"
          value={filter.disposition}
          onChange={(v) => set("disposition", v)}
          options={DISPOSITIONS}
        />
        <FilterSelect
          label="direction"
          value={filter.direction}
          onChange={(v) => set("direction", v)}
          options={["inbound", "outbound"]}
        />
        <DebouncedInput
          value={params.get("rule") ?? ""}
          onCommit={commitRule}
          placeholder="Rule ID"
          aria-label="Rule ID"
          className="h-7 w-48 font-mono text-xs"
        />
        <DebouncedInput
          value={params.get("min_score") ?? ""}
          onCommit={commitMin}
          placeholder="Min score"
          aria-label="Minimum score"
          inputMode="numeric"
          className="h-7 w-24 text-xs"
        />
        {active && (
          <Button variant="ghost" size="sm" onClick={clear}>
            <XIcon /> Clear
          </Button>
        )}
      </div>
      <MessagesTable filter={filter} />
    </div>
  )
}
