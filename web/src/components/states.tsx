import type * as React from "react"
import { CloudOffIcon, GhostIcon, RotateCwIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { ApiError } from "@/api/client"
import { Button } from "@/components/ui/button"
import { cn } from "@/lib/utils"

function Skeleton({ className }: { className?: string }) {
  return <div className={cn("animate-pulse rounded-md bg-head", className)} />
}

/** Pulsing placeholder rows in the shape of a table. */
export function LoadingRows({ rows = 8, className }: { rows?: number; className?: string }) {
  const { t } = useTranslation()
  return (
    <div className={cn("flex flex-col", className)} aria-busy="true" aria-label={t("common.loading")}>
      <Skeleton className="mb-2 h-9 rounded-lg" />
      <div className="overflow-hidden rounded-lg border">
        {Array.from({ length: rows }, (_, i) => (
          <div key={i} className="h-11 animate-pulse border-b bg-row last:border-b-0">
            <div className="mx-3 mt-4 h-3 rounded bg-head" style={{ width: `${40 + ((i * 37) % 50)}%` }} />
          </div>
        ))}
      </div>
    </div>
  )
}

export function LoadingBlock({ className }: { className?: string }) {
  const { t } = useTranslation()
  return (
    <div
      aria-busy="true"
      aria-label={t("common.loading")}
      className={cn("h-40 w-full animate-pulse rounded-lg border bg-card", className)}
    />
  )
}

function Frame({ className, children, role }: { className?: string; children: React.ReactNode; role?: string }) {
  return (
    <div
      role={role}
      className={cn(
        "flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed px-6 py-12 text-center text-sm",
        className
      )}
    >
      {children}
    </div>
  )
}

export function ErrorState({
  error,
  onRetry,
  className,
}: {
  error: unknown
  onRetry?: () => void
  className?: string
}) {
  const { t } = useTranslation()
  const status = error instanceof ApiError ? error.status : undefined
  // The server's error text is shown as it comes.
  const text = error instanceof Error ? error.message : typeof error === "string" ? error : t("states.unknownError")
  return (
    <Frame role="alert" className={cn("border-tone-red/40", className)}>
      <CloudOffIcon className="size-10 text-tone-red" strokeWidth={1.5} />
      <div className="text-base font-medium">{status === 404 ? t("states.notFound") : t("states.couldNotLoad")}</div>
      <div className="max-w-md break-words text-muted-foreground">
        {status ? t("states.httpError", { status, text }) : text}
      </div>
      {onRetry && (
        <Button variant="outline" size="sm" onClick={onRetry} className="mt-2">
          <RotateCwIcon /> {t("common.retry")}
        </Button>

      )}
    </Frame>
  )
}

export function EmptyState({
  title,
  children,
  icon: Icon = GhostIcon,
  className,
  action,
}: {
  title: string
  children?: React.ReactNode
  icon?: React.ComponentType<{ className?: string; strokeWidth?: number }>
  className?: string
  action?: React.ReactNode
}) {
  return (
    <Frame className={className}>
      <Icon className="size-10 text-muted-foreground" strokeWidth={1.5} />
      <div className="text-base font-medium">{title}</div>
      {children && <div className="max-w-lg text-muted-foreground">{children}</div>}
      {action && <div className="mt-2">{action}</div>}
    </Frame>
  )
}
