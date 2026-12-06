import { useNavigate, useParams } from "react-router"
import { ArrowLeftIcon } from "lucide-react"

import { MessageView } from "@/components/message-view"
import { Breadcrumbs, Page } from "@/components/page"
import { Button } from "@/components/ui/button"
import { useHotkeys } from "@/hooks/use-hotkeys"

export function MessagePage() {
  const { id = "" } = useParams()
  const navigate = useNavigate()

  const back = () => {
    // Back to wherever the user came from (the filtered list), or the list.
    if (window.history.state?.idx > 0) navigate(-1)
    else navigate("/messages")
  }
  useHotkeys({ Escape: back })

  return (
    <Page>
      <div className="flex flex-wrap items-center gap-3">
        <Button variant="outline" size="sm" onClick={back}>
          <ArrowLeftIcon /> Back
        </Button>
        <Breadcrumbs
          items={[
            { label: "Overview", to: "/" },
            { label: "Messages", to: "/messages" },
            { label: id },
          ]}
        />
      </div>
      <MessageView id={id} />
    </Page>
  )
}
