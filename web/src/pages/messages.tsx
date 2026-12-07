import { MessageFilterBar } from "@/components/message-filters"
import { RefreshButton } from "@/components/filters"
import { MessagesTable } from "@/components/messages-table"
import { MessageView } from "@/components/message-view"
import { Page, PageHeader, SidePanel } from "@/components/page"
import { Button } from "@/components/ui/button"
import { useMessageFilter } from "@/hooks/use-message-filter"
import { useOpenItem } from "@/hooks/use-param"

export function MessagesPage() {
  const state = useMessageFilter("messages")
  const { filter, active, reset } = state
  const { openId, open } = useOpenItem()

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
        description="All processed mail, newest first."
      />
      <MessageFilterBar state={state} end={<RefreshButton keys={[["messages"]]} />} />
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
