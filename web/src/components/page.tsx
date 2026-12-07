import * as React from "react"
import { Link } from "react-router"
import { ChevronRightIcon, GripVerticalIcon, InfoIcon, Maximize2Icon, XIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { buttonVariants } from "@/components/ui/button"
import { cn } from "@/lib/utils"

export interface Crumb {
  label: string
  to?: string
}

export function Breadcrumbs({ items }: { items: Crumb[] }) {
  const { t } = useTranslation()
  return (
    <nav aria-label={t("panel.breadcrumb")}>
      <ol className="flex flex-wrap items-center gap-1.5 text-sm text-muted-foreground">
        {items.map((c, i) => (
          <li key={i} className="inline-flex min-w-0 items-center gap-1.5">
            {c.to ? (
              <Link to={c.to} className="truncate transition-colors hover:text-foreground" title={c.label}>
                {c.label}
              </Link>
            ) : (
              <span aria-current="page" className="max-w-[40ch] truncate text-foreground" title={c.label}>
                {c.label}
              </span>
            )}
            {i < items.length - 1 && <ChevronRightIcon aria-hidden className="size-3.5 shrink-0" />}
          </li>
        ))}
      </ol>
    </nav>
  )
}

/**
 * The page heading: breadcrumbs, a title with optional chips beside it, a
 * one-line description, and the page actions on the right.
 */
export function PageHeader({
  crumbs,
  title,
  extra,
  description,
  actions,
  titleTestId,
}: {
  crumbs?: Crumb[]
  title: React.ReactNode
  extra?: React.ReactNode
  description?: React.ReactNode
  actions?: React.ReactNode
  titleTestId?: string
}) {
  return (
    <header className="flex flex-col gap-4">
      {crumbs && <Breadcrumbs items={crumbs} />}
      <div className="flex flex-wrap items-start gap-x-6 gap-y-3">
        <div className="flex min-w-0 flex-1 basis-80 flex-col gap-2">
          <div className="flex min-w-0 flex-wrap items-center gap-3">
            <h1 className="min-w-0 text-2xl font-medium tracking-tight break-words" data-testid={titleTestId}>
              {title}
            </h1>
            {extra}
          </div>
          {description && <div className="max-w-3xl text-sm text-muted-foreground">{description}</div>}
        </div>
        {actions && <div className="flex flex-wrap items-center gap-2">{actions}</div>}
      </div>
    </header>
  )
}

/** Page body with the console's padding; an optional side panel sits to the right, full height. */
export function Page({
  children,
  aside,
  className,
}: {
  children: React.ReactNode
  aside?: React.ReactNode
  className?: string
}) {
  return (
    <div className="flex min-h-svh min-w-0">
      <div className={cn("flex min-w-0 flex-1 flex-col gap-6 px-7 py-8 2xl:px-12 2xl:py-10", className)}>
        {children}
      </div>
      {aside}
    </div>
  )
}

/** Dashboard tile: brand icon and label on top, a large number below. */
export function StatTile({
  icon: Icon,
  label,
  value,
  sub,
  to,
  className,
  tone,
}: {
  icon: React.ComponentType<{ className?: string }>
  label: string
  value: React.ReactNode
  sub?: React.ReactNode
  to?: string
  className?: string
  tone?: string
}) {
  const body = (
    <div
      className={cn(
        "@container flex h-full flex-col gap-3 rounded-lg border bg-card p-4 transition-colors",
        to && "hover:border-nav-border",
        className
      )}
    >
      <div className="flex min-w-0 items-center gap-2">
        <Icon className={cn("size-5 shrink-0 text-brand", tone)} />
        <span className="min-w-0 text-sm leading-tight break-words text-label">{label}</span>
      </div>
      <div className="text-2xl font-normal tracking-tight whitespace-nowrap tabular-nums @[8.5rem]:text-3xl">{value}</div>
      {sub && <div className="-mt-1 text-xs text-muted-foreground">{sub}</div>}
    </div>
  )
  return to ? (
    <Link to={to} className="block rounded-lg outline-none focus-visible:ring-2 focus-visible:ring-ring">
      {body}
    </Link>
  ) : (
    body
  )
}

/** A short explanatory note at the top of a page. */
export function Callout({ children, className }: { children: React.ReactNode; className?: string }) {
  return (
    <div className={cn("flex items-start gap-3 rounded-lg border bg-card px-4 py-3 text-sm text-label", className)}>
      <InfoIcon className="mt-0.5 size-4 shrink-0 text-tone-blue" />
      <div className="min-w-0 leading-relaxed">{children}</div>
    </div>
  )
}

const PANEL_KEY = "scalemail-panel-width"
const MIN_W = 440

function clampWidth(w: number) {
  const max = Math.max(MIN_W, window.innerWidth - 520)
  return Math.round(Math.min(max, Math.max(MIN_W, w)))
}

/**
 * The master-detail side panel: sticky beside the list at full height, with
 * its own scroll, a drag handle on its left edge to resize it, an expand
 * link to the full page and a close button.
 */
export function SidePanel({
  label,
  title,
  expandTo,
  onClose,
  children,
}: {
  label: string
  title?: React.ReactNode
  expandTo?: string
  onClose: () => void
  children: React.ReactNode
}) {
  const { t } = useTranslation()
  const [width, setWidth] = React.useState(() => {
    let w = 720
    try {
      const v = Number(localStorage.getItem(PANEL_KEY))
      if (v) w = v
    } catch {
      // storage disabled
    }
    return clampWidth(Math.min(w, window.innerWidth * 0.46))
  })
  const drag = React.useRef<{ x: number; w: number } | null>(null)
  const scroller = React.useRef<HTMLDivElement>(null)

  React.useEffect(() => {
    scroller.current?.scrollTo?.({ top: 0 })
  }, [expandTo])

  const save = (w: number) => {
    try {
      localStorage.setItem(PANEL_KEY, String(w))
    } catch {
      // storage disabled
    }
  }

  return (
    <aside
      aria-label={label}
      className="sticky top-0 flex h-svh shrink-0 border-l bg-background animate-in fade-in-0 slide-in-from-right-4 duration-150"
      // Width through the style prop (CSSOM), which the CSP allows.
      style={{ width }}
    >
      <button
        type="button"
        aria-label={t("panel.resize")}
        className="group absolute inset-y-0 -left-1.5 z-10 flex w-3 cursor-col-resize items-center justify-center outline-none"
        onPointerDown={(e) => {
          e.currentTarget.setPointerCapture(e.pointerId)
          drag.current = { x: e.clientX, w: width }
        }}
        onPointerMove={(e) => {
          if (!drag.current) return
          setWidth(clampWidth(drag.current.w + drag.current.x - e.clientX))
        }}
        onPointerUp={() => {
          drag.current = null
          save(width)
        }}
        onKeyDown={(e) => {
          if (e.key === "ArrowLeft" || e.key === "ArrowRight") {
            e.preventDefault()
            const w = clampWidth(width + (e.key === "ArrowLeft" ? 40 : -40))
            setWidth(w)
            save(w)
          }
        }}
      >
        <span className="h-full w-px bg-transparent transition-colors group-hover:bg-nav-border group-focus-visible:bg-ring" />
        <GripVerticalIcon className="absolute size-3.5 rounded-sm bg-background text-muted-foreground opacity-0 transition-opacity group-hover:opacity-100" />
      </button>
      <div className="flex min-w-0 flex-1 flex-col">
        <div className="flex h-14 shrink-0 items-center gap-2 border-b px-5">
          <span className="min-w-0 flex-1 truncate text-sm font-medium text-subtle">{title ?? label}</span>
          {expandTo && (
            <Link
              to={expandTo}
              className={buttonVariants({ variant: "ghost", size: "xs" })}
              title={t("panel.openFullPage")}
            >
              <Maximize2Icon /> {t("panel.fullPage")}
            </Link>
          )}
          <button
            type="button"
            onClick={onClose}
            className={buttonVariants({ variant: "ghost", size: "icon-sm" })}
            aria-label={t("panel.close")}
            title={t("common.close")}

          >
            <XIcon />
          </button>
        </div>
        <div ref={scroller} className="min-h-0 flex-1 overflow-y-auto px-5 py-5">
          {children}
        </div>
      </div>
    </aside>
  )
}
