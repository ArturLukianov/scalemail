import type * as React from "react"
import { useTranslation } from "react-i18next"

import {
  AlertDialog,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from "@/components/ui/alert-dialog"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"

/** Label above a control, with an optional error line below it. */
export function FormField({
  label,
  htmlFor,
  error,
  className,
  children,
}: {
  label: string
  htmlFor?: string
  error?: string
  className?: string
  children: React.ReactNode
}) {
  return (
    <div className={cn("flex min-w-0 flex-col gap-1.5", className)}>
      <label htmlFor={htmlFor} className="text-xs font-medium text-label">
        {label}
      </label>
      {children}
      {error && (
        <p role="alert" className="text-xs break-words text-tone-red">
          {error}
        </p>
      )}
    </div>
  )
}

/** A small modal form: icon and title, fields, an error line, Cancel and a submit button. */
export function FormDialog({
  open,
  onOpenChange,
  title,
  icon: Icon,
  tone = "green",
  submitLabel,
  busy,
  error,
  canSubmit = true,
  onSubmit,
  children,
}: {
  open: boolean
  onOpenChange: (open: boolean) => void
  title: string
  icon: React.ComponentType<{ className?: string }>
  tone?: "green" | "red"
  submitLabel: string
  busy?: boolean
  error?: string
  canSubmit?: boolean
  onSubmit: () => void
  children: React.ReactNode
}) {
  const { t } = useTranslation()
  return (
    <AlertDialog open={open} onOpenChange={onOpenChange}>
      <AlertDialogContent>
        <form
          className="grid gap-5"
          onSubmit={(e) => {
            e.preventDefault()
            if (canSubmit && !busy) onSubmit()
          }}
        >
          <AlertDialogHeader className="items-center">
            <div
              className={cn(
                "flex size-10 shrink-0 items-center justify-center rounded-md",
                tone === "red" ? "bg-tone-red-bg text-tone-red" : "bg-tone-green-bg text-tone-green"
              )}
            >
              <Icon className="size-5" />
            </div>
            <AlertDialogTitle>{title}</AlertDialogTitle>
          </AlertDialogHeader>
          <div className="flex flex-col gap-4">{children}</div>
          {error && (
            <p role="alert" className="text-sm break-words text-tone-red">
              {error}
            </p>
          )}
          <AlertDialogFooter>
            <AlertDialogCancel type="button">{t("common.cancel")}</AlertDialogCancel>

            <Button type="submit" disabled={!canSubmit || busy}>
              {submitLabel}
            </Button>
          </AlertDialogFooter>
        </form>
      </AlertDialogContent>
    </AlertDialog>
  )
}
