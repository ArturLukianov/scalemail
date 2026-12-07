import { useTranslation } from "react-i18next"

import { usePolicy } from "@/api/hooks"
import { MonitorBadge } from "@/components/badges"
import { MessageFilterBar } from "@/components/message-filters"
import { RefreshButton } from "@/components/filters"
import { MessagesTable } from "@/components/messages-table"
import { MessageView } from "@/components/message-view"
import { Page, PageHeader, SidePanel } from "@/components/page"
import { Button } from "@/components/ui/button"
import { useMessageFilter } from "@/hooks/use-message-filter"
import { useOpenItem } from "@/hooks/use-param"

export function MessagesPage() {
  const { t } = useTranslation()
  const state = useMessageFilter("messages")
  const { filter, active, reset } = state
  const { openId, open } = useOpenItem()
  const monitor = usePolicy().data?.mode === "monitor"

  return (
    <Page
      aside={
        openId && (
          <SidePanel
            label={t("nav.message")}
            title={t("messages.details")}
            expandTo={`/messages/${encodeURIComponent(openId)}`}
            onClose={() => open(undefined)}
          >
            <MessageView id={openId} />
          </SidePanel>
        )
      }
    >
      <PageHeader
        crumbs={[{ label: t("nav.overview"), to: "/" }, { label: t("nav.messages") }]}
        title={t("messages.title")}
        extra={monitor && <MonitorBadge />}
        description={t("messages.description")}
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
        emptyText={active ? t("common.nothingMatches") : t("messages.noMailYet")}
        emptyAction={
          active ? (
            <Button variant="outline" size="sm" onClick={reset}>
              {t("common.resetFilters")}
            </Button>
          ) : undefined
        }
      />
    </Page>
  )
}
