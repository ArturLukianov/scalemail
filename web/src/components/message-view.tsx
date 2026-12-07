import * as React from "react"
import { Link } from "react-router"
import { ArchiveRestoreIcon, DownloadIcon, ShieldBanIcon, Trash2Icon } from "lucide-react"

import { useMe } from "@/api/auth"
import type { MessageDetail } from "@/api/client"
import { useMessage, usePolicy, useQuarantineAction } from "@/api/hooks"
import { BlockSender } from "@/components/blocklist"
import { Confirm } from "@/components/confirm"
import { MessageDetailView } from "@/components/message-detail"
import { ErrorState, LoadingBlock } from "@/components/states"
import { useToast } from "@/components/toast"
import { Button, buttonVariants } from "@/components/ui/button"
import { entryIds } from "@/lib/blocklist"
import { parseAddress } from "@/lib/format"

function Actions({ m }: { m: MessageDetail }) {
  const action = useQuarantineAction()
  const toast = useToast()
  const [confirm, setConfirm] = React.useState<"release" | "delete" | null>(null)
  const held = m.state === "held"
  const stored = m.state === "held" || m.state === "released"
  const operate = useMe().can("operate")

  const act = (kind: "release" | "delete") =>
    action.mutate(
      { id: m.id, action: kind },
      {
        onSuccess: () => toast("success", kind === "release" ? "Message released." : "Message deleted."),
        onError: (e) => toast("error", `${kind === "release" ? "Release" : "Delete"} failed: ${e.message}`),
      }
    )

  if (!stored) return null
  return (
    <>
      {/* Our own API, served as an attachment of type message/rfc822, so the
          browser downloads it and never renders it. */}
      <a
        className={buttonVariants({ variant: "outline", size: "sm" })}
        href={`/api/messages/${encodeURIComponent(m.id)}/raw`}
        download
      >
        <DownloadIcon /> Original
      </a>
      {operate && held && (
        <Button size="sm" variant="outline" disabled={action.isPending} onClick={() => setConfirm("release")}>
          <ArchiveRestoreIcon /> Release
        </Button>
      )}
      {operate && (
        <Button size="sm" variant="destructive" disabled={action.isPending} onClick={() => setConfirm("delete")}>
          <Trash2Icon /> Delete
        </Button>
      )}
      <Confirm
        open={confirm === "release"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Release this message?"
        confirmLabel="Release"
        onConfirm={() => act("release")}
      >
        It is delivered to {m.rcpt_to.length === 1 ? "its recipient" : `its ${m.rcpt_to.length} recipients`} through
        the mail server. Score {m.score}, {m.findings_count} finding{m.findings_count === 1 ? "" : "s"}.
      </Confirm>
      <Confirm
        open={confirm === "delete"}
        onOpenChange={(o) => !o && setConfirm(null)}
        title="Delete this message for good?"
        confirmLabel="Delete"
        destructive
        onConfirm={() => act("delete")}
      >
        The stored original is removed and can no longer be released or downloaded. The record of what the gateway
        found is kept.
      </Confirm>
    </>
  )
}

/** One message with its actions, as used by the side panel and the full page. */
export function MessageView({ id }: { id: string }) {
  const q = useMessage(id)
  const policy = usePolicy()

  if (q.isPending) {
    return (
      <div className="flex flex-col gap-5">
        <LoadingBlock className="h-16" />
        <div className="grid gap-5 lg:grid-cols-2">
          <LoadingBlock className="h-56" />
          <LoadingBlock className="h-56" />
        </div>
        <LoadingBlock className="h-64" />
      </div>
    )
  }
  if (q.isError) return <ErrorState error={q.error} onRetry={() => void q.refetch()} />
  const m = q.data
  return (
    <MessageDetailView
      message={m}
      thresholds={policy.data?.thresholds}
      actions={<Actions m={m} />}
      senderAction={<BlockSender from={parseAddress(m.header_from).address} envelope={m.envelope.mail_from ?? m.mail_from} />}
      findingExtra={(f) => f.rule_id === "BLOCK-SENDER" && <BlockEntryLinks ids={m.annotations["blocklist.entries"]} />}
    />
  )
}

/** Links from a BLOCK-SENDER finding to the entries it matched (IDs from the built-in plugin). */
function BlockEntryLinks({ ids }: { ids?: string }) {
  return entryIds(ids).map((id) => (
    <Link
      key={id}
      to={`/policy/blocklist?id=${id}`}
      className="inline-flex h-6 items-center gap-1 rounded-md bg-tone-red-bg px-2 text-xs font-medium text-tone-red hover:underline"
    >
      <ShieldBanIcon className="size-3" /> entry {id}
    </Link>
  ))
}
