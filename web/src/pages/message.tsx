import * as React from "react"
import { useNavigate, useParams } from "react-router"
import { ArchiveRestoreIcon, ArrowLeftIcon, DownloadIcon, Trash2Icon } from "lucide-react"

import { useMessage, usePolicy, useQuarantineAction } from "@/api/hooks"
import { Confirm } from "@/components/confirm"
import { MessageDetailView } from "@/components/message-detail"
import { ErrorState, LoadingBlock } from "@/components/states"
import { useToast } from "@/components/toast"
import { Button, buttonVariants } from "@/components/ui/button"
import { useHotkeys } from "@/hooks/use-hotkeys"

export function MessagePage() {
  const { id = "" } = useParams()
  const navigate = useNavigate()
  const q = useMessage(id)
  const policy = usePolicy()
  const action = useQuarantineAction()
  const toast = useToast()
  const [confirm, setConfirm] = React.useState<"release" | "delete" | null>(null)

  const back = () => {
    // Back to wherever the user came from (the filtered list), or the list.
    if (window.history.state?.idx > 0) navigate(-1)
    else navigate("/messages")
  }
  useHotkeys({ Escape: back })

  const act = (kind: "release" | "delete") =>
    action.mutate(
      { id, action: kind },
      {
        onSuccess: () => toast("success", kind === "release" ? "Message released." : "Message deleted."),
        onError: (e) => toast("error", `${kind === "release" ? "Release" : "Delete"} failed: ${e.message}`),
      }
    )

  const backButton = (
    <Button variant="ghost" size="sm" onClick={back}>
      <ArrowLeftIcon /> Back
    </Button>
  )

  if (q.isPending) {
    return (
      <div className="flex flex-col gap-4">
        <div>{backButton}</div>
        <LoadingBlock className="h-10" />
        <div className="grid gap-4 lg:grid-cols-3">
          <LoadingBlock />
          <LoadingBlock />
          <LoadingBlock />
        </div>
        <LoadingBlock className="h-64" />
      </div>
    )
  }
  if (q.isError) {
    return (
      <div className="flex flex-col gap-4">
        <div>{backButton}</div>
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      </div>
    )
  }

  const m = q.data
  const held = m.state === "held"
  const stored = m.state === "held" || m.state === "released"
  const actions = (
    <>
      {backButton}
      {stored && (
        // Our own API, served as an attachment of type message/rfc822, so the
        // browser downloads it and never renders it.
        <a
          className={buttonVariants({ variant: "outline", size: "sm" })}
          href={`/api/messages/${encodeURIComponent(m.id)}/raw`}
          download
        >
          <DownloadIcon /> Original
        </a>
      )}
      {held && (
        <Button size="sm" variant="outline" disabled={action.isPending} onClick={() => setConfirm("release")}>
          <ArchiveRestoreIcon /> Release
        </Button>
      )}
      {stored && (
        <Button size="sm" variant="destructive" disabled={action.isPending} onClick={() => setConfirm("delete")}>
          <Trash2Icon /> Delete
        </Button>
      )}
    </>
  )

  return (
    <>
      <MessageDetailView message={m} thresholds={policy.data?.thresholds} actions={actions} />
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
