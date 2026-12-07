import { useNavigate, useParams } from "react-router"
import { ArrowLeftIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { MessageView } from "@/components/message-view"
import { Breadcrumbs, Page } from "@/components/page"
import { Button } from "@/components/ui/button"
import { useHotkeys } from "@/hooks/use-hotkeys"

export function MessagePage() {
  const { t } = useTranslation()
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
          <ArrowLeftIcon /> {t("common.back")}
        </Button>
        <Breadcrumbs
          items={[
            { label: t("nav.overview"), to: "/" },
            { label: t("nav.messages"), to: "/messages" },

            { label: id },
          ]}
        />
      </div>
      <MessageView id={id} />
    </Page>
  )
}
