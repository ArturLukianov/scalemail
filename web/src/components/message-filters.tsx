import * as React from "react"

import { DISPOSITIONS } from "@/api/client"
import { useRules } from "@/api/hooks"
import { DispositionBadge, StateBadge } from "@/components/badges"
import { FacetInput, FacetMenu, FilterBar, ResetFilters, SearchInput } from "@/components/filters"
import { HELD_STATES, type MessageFilterMode, type useMessageFilter } from "@/hooks/use-message-filter"

/** Search, facets and reset for a message list; `end` goes to the right (refresh, counts). */
export function MessageFilterBar({
  mode = "messages",
  state,
  end,
}: {
  mode?: MessageFilterMode
  state: ReturnType<typeof useMessageFilter>
  end?: React.ReactNode
}) {
  const { filter, params, set, active, reset } = state
  const rules = useRules("30d")
  const commitQ = React.useCallback((v: string) => set({ q: v.trim() || undefined }), [set])
  const ruleSuggestions = (rules.data?.items ?? [])
    .filter((r) => r.count > 0)
    .sort((a, b) => b.count - a.count)
    .map((r) => ({ value: r.id, hint: r.count }))

  return (
    <FilterBar
      end={end}
      search={
        <SearchInput
          value={params.get("q") ?? ""}
          onCommit={commitQ}
          placeholder="Search sender, recipient or subject"
          label="Search"
        />
      }
    >
      {mode === "messages" ? (
        <FacetMenu
          label="Verdict"
          value={filter.disposition}
          onChange={(v) => set({ disposition: v })}
          options={DISPOSITIONS.map((d) => ({ value: d, label: <DispositionBadge value={d} className="h-5" /> }))}
        />
      ) : (
        <FacetMenu
          label="State"
          value={filter.state}
          onChange={(v) => set({ state: v === "held" ? undefined : v })}
          options={HELD_STATES.map((s) => ({ value: s, label: <StateBadge value={s} /> }))}
          required
        />
      )}
      <FacetMenu
        label="Direction"
        value={filter.direction}
        onChange={(v) => set({ direction: v })}
        options={[
          { value: "inbound", label: "inbound" },
          { value: "outbound", label: "outbound" },
        ]}
      />
      <FacetInput
        label="Rule"
        value={filter.rule}
        onChange={(v) => set({ rule: v })}
        placeholder="HEUR-DISPLAY-NAME-SPOOF"
        normalize={(v) => v.trim().toUpperCase()}
        suggestions={ruleSuggestions}
        mono
      />
      <FacetInput
        label="Min score"
        value={filter.min_score !== undefined ? String(filter.min_score) : undefined}
        onChange={(v) => set({ min_score: v })}
        placeholder="10"
        inputMode="numeric"
        validate={(v) => /^-?\d+$/.test(v)}
        suggestions={[
          { value: "5", hint: "tag" },
          { value: "10", hint: "quarantine" },
          { value: "20", hint: "reject" },
        ]}
      />
      <ResetFilters count={active} onReset={reset} />
    </FilterBar>
  )
}
