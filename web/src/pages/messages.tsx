import * as React from "react"

import { DISPOSITIONS, type Direction, type Disposition, type MessageQuery } from "@/api/client"
import { useRules } from "@/api/hooks"
import { DispositionBadge } from "@/components/badges"
import {
  FacetInput,
  FacetMenu,
  FilterBar,
  RefreshButton,
  ResetFilters,
  SearchInput,
} from "@/components/filters"
import { useOpenItem, useParam } from "@/hooks/use-param"
import { MessagesTable } from "@/components/messages-table"
import { MessageView } from "@/components/message-view"
import { Page, PageHeader, SidePanel } from "@/components/page"
import { Button } from "@/components/ui/button"

const FILTER_KEYS = ["q", "disposition", "direction", "rule", "min_score"] as const

/** The list filter, read from the URL so that links (a rule's messages) and reloads keep it. */
function useMessageFilter() {
  const [params, set] = useParam()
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
  const active = FILTER_KEYS.filter((k) => params.get(k)).length
  const reset = () => set(Object.fromEntries(FILTER_KEYS.map((k) => [k, undefined])))
  return { filter, params, set, active, reset }
}

export function MessagesPage() {
  const { filter, params, set, active, reset } = useMessageFilter()
  const { openId, open } = useOpenItem()
  const rules = useRules("30d")
  const commitQ = React.useCallback((v: string) => set({ q: v.trim() || undefined }), [set])

  const ruleSuggestions = (rules.data?.items ?? [])
    .filter((r) => r.count > 0)
    .sort((a, b) => b.count - a.count)
    .map((r) => ({ value: r.id, hint: r.count }))

  return (
    <Page
      aside={
        openId && (
          <SidePanel
            label="Message"
            title="Message details"
            expandTo={`/messages/${encodeURIComponent(openId)}`}
            onClose={() => open(undefined)}
          >
            <MessageView id={openId} />
          </SidePanel>
        )
      }
    >
      <PageHeader
        crumbs={[{ label: "Overview", to: "/" }, { label: "Messages" }]}
        title="Messages"
        description="Every message the gateway processed, newest first. Select a row to inspect it beside the list."
      />
      <FilterBar
        end={<RefreshButton keys={[["messages"]]} />}
        search={
<SearchInput
          value={params.get("q") ?? ""}
          onCommit={commitQ}
          placeholder="Search sender, recipient or subject"
          label="Search"
        />
        }
      >

        <FacetMenu
          label="Verdict"
          value={filter.disposition}
          onChange={(v) => set({ disposition: v })}
          options={DISPOSITIONS.map((d) => ({ value: d, label: <DispositionBadge value={d} className="h-5" /> }))}
        />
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
      <MessagesTable
        filter={filter}
        openId={openId}
        onOpen={open}
        compact={!!openId}
        filtered={{
          disposition: !!filter.disposition,
          direction: !!filter.direction,
          score: filter.min_score !== undefined,
        }}
        emptyText={active ? "Nothing matches these filters." : "The gateway has not processed any mail yet."}
        emptyAction={
          active ? (
            <Button variant="outline" size="sm" onClick={reset}>
              Reset filters
            </Button>
          ) : undefined
        }
      />
    </Page>
  )
}
