import type * as React from "react"
import { AlertTriangleIcon, InboxIcon, RotateCwIcon } from "lucide-react"

import { ApiError } from "@/api/client"
import { Button } from "@/components/ui/button"
import { Skeleton } from "@/components/ui/skeleton"
import { cn } from "@/lib/utils"

export function LoadingRows({ rows = 8, className }: { rows?: number; className?: string }) {
  return (
    <div className={cn("flex flex-col gap-2", className)} aria-busy="true" aria-label="Loading">
      {Array.from({ length: rows }, (_, i) => (
        <Skeleton key={i} className="h-7 w-full" />
      ))}
    </div>
  )
}

export function LoadingBlock({ className }: { className?: string }) {
  return <Skeleton aria-busy="true" aria-label="Loading" className={cn("h-40 w-full", className)} />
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
  const status = error instanceof ApiError ? error.status : undefined
  const text =
    error instanceof Error ? error.message : typeof error === "string" ? error : "Unknown error"
  return (
    <div
      role="alert"
      className={cn(
        "flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed border-destructive/40 p-8 text-center text-sm",
        className
      )}
    >
      <AlertTriangleIcon className="size-6 text-destructive" />
      <div className="font-medium">
        {status === 404 ? "Not found" : "Could not load this view"}
      </div>
      <div className="max-w-md break-words text-muted-foreground">
        {status ? `HTTP ${status}: ` : ""}
        {text}
      </div>
      {onRetry && (
        <Button variant="outline" size="sm" onClick={onRetry}>
          <RotateCwIcon /> Retry
        </Button>
      )}
    </div>
  )
}

export function EmptyState({
  title,
  children,
  icon: Icon = InboxIcon,
  className,
}: {
  title: string
  children?: React.ReactNode
  icon?: React.ComponentType<{ className?: string }>
  className?: string
}) {
  return (
    <div
      className={cn(
        "flex flex-col items-center justify-center gap-2 rounded-lg border border-dashed p-8 text-center text-sm",
        className
      )}
    >
      <Icon className="size-6 text-muted-foreground" />
      <div className="font-medium">{title}</div>
      {children && <div className="max-w-md text-muted-foreground">{children}</div>}
    </div>
  )
}
