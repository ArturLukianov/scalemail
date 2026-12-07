import * as React from "react"
import { CheckIcon, CopyIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { cn } from "@/lib/utils"

/** Copies the original (not defanged) value to the clipboard. */
export function CopyButton({
  value,
  label: labelProp,
  className,
}: {
  value: string
  label?: string
  className?: string
}) {
  const { t } = useTranslation()
  const label = labelProp ?? t("common.copyOriginal")
  const [done, setDone] = React.useState(false)

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(value)
      setDone(true)
      window.setTimeout(() => setDone(false), 1500)
    } catch {
      // The clipboard API needs a secure context; 127.0.0.1 and localhost are.
    }
  }
  return (
    <button
      type="button"
      onClick={(e) => {
        e.stopPropagation()
        void copy()
      }}
      title={label}
      aria-label={label}
      className={cn(
        "inline-flex size-5 shrink-0 items-center justify-center rounded text-muted-foreground hover:bg-muted hover:text-foreground",
        className
      )}
    >
      {done ? <CheckIcon className="size-3.5" /> : <CopyIcon className="size-3.5" />}
    </button>
  )
}
