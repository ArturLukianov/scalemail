import type * as React from "react"
import { cn } from "cn"

/** A raised surface: one step lighter than the page, thin border, 8 px radius. */
function Card({ className, ...props }: React.ComponentProps<"div">) {
  return (
    <div
      data-slot="card"
      className={cn("min-w-0 rounded-lg border bg-card text-card-foreground", className)}
      {...props}
    />
  )
}

/** Card heading row: an optional brand icon, a muted title, a count and actions on the right. */
function CardHeader({
  title,
  count,
  icon: Icon,
  action,
  className,
  children,
}: {
  title: React.ReactNode
  count?: React.ReactNode
  icon?: React.ComponentType<{ className?: string }>
  action?: React.ReactNode
  className?: string
  children?: React.ReactNode
}) {
  return (
    <div className={cn("flex min-h-12 flex-wrap items-center gap-x-2 gap-y-1 px-4 pt-3 pb-2", className)}>
      {Icon && <Icon className="size-5 shrink-0 text-brand" />}
      <h2 className="text-[15px] font-medium text-subtle">{title}</h2>
      {count !== undefined && (
        <span className="rounded-full bg-secondary px-2 py-0.5 font-mono text-[11px] text-muted-foreground tabular-nums">
          {count}
        </span>
      )}
      {children}
      {action && <div className="ml-auto flex items-center gap-2">{action}</div>}
    </div>
  )
}

function CardContent({ className, ...props }: React.ComponentProps<"div">) {
  return <div data-slot="card-content" className={cn("min-w-0 px-4 pb-4", className)} {...props} />
}

export { Card, CardHeader, CardContent }
