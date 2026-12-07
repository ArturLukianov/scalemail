import type * as React from "react"
import { ArrowDownIcon, ArrowUpIcon, ChevronsUpDownIcon, ShieldAlertIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import type { PostureStatus } from "@/api/client"
import { Chip } from "@/components/badges"
import { Card, CardContent, CardHeader } from "@/components/ui/card"
import { TableHead } from "@/components/ui/table"
import { STATUS_ICON, STATUS_TONE } from "@/lib/posture"
import { cn } from "@/lib/utils"

// Small pieces shared by the posture page, its tabs and its side panel.
// Every value that comes from DNS, a remote server or a report is rendered
// as a text child: never as markup, never as a link.

export function StatusBadge({ value, className }: { value: string; className?: string }) {
  const { t } = useTranslation()
  const s = (value in STATUS_TONE ? value : "unknown") as PostureStatus
  const Icon = STATUS_ICON[s]
  return (
    <Chip tone={STATUS_TONE[s]} className={className}>
      <Icon className="size-3" />
      {t(`posture.status.${s}`)}
    </Chip>
  )
}

/** A report whose mail did not pass DMARC: anyone could have sent it. */
export function UnauthBadge() {
  const { t } = useTranslation()
  return (
    <Chip tone="amber" title={t("posture.dmarc.unauthTitle")} className="h-5 px-1.5 text-[11px]">
      <ShieldAlertIcon className="size-3" />
      {t("posture.dmarc.unauth")}
    </Chip>
  )
}

/** A labelled card in the panel or a tab. */
export function Section({
  title,
  icon,
  count,
  action,
  className,
  children,
}: {
  title: string
  icon?: React.ComponentType<{ className?: string }>
  count?: number
  action?: React.ReactNode
  className?: string
  children: React.ReactNode
}) {
  return (
    <Card className={className}>
      <CardHeader title={title} icon={icon} count={count} action={action} />
      <CardContent>{children}</CardContent>
    </Card>
  )
}

/** Label and value pairs in two columns. */
export function Facts({ rows, className }: { rows: [string, React.ReactNode][]; className?: string }) {
  return (
    <dl className={cn("grid grid-cols-[minmax(7rem,auto)_1fr] gap-x-4 gap-y-1.5 text-sm", className)}>
      {rows.map(([k, v]) => (
        <div key={k} className="contents">
          <dt className="text-muted-foreground">{k}</dt>
          <dd className="min-w-0 break-words">{v}</dd>
        </div>
      ))}
    </dl>
  )
}

/** Raw text from outside, one line per entry, monospace. */
export function RawLines({ lines }: { lines: string[] }) {
  return (
    <pre className="max-h-64 overflow-auto rounded-md border bg-row px-3 py-2 font-mono text-xs leading-relaxed whitespace-pre-wrap break-all">
      {lines.join("\n")}
    </pre>
  )
}

/** A segmented control in the style of the statistics window picker. */
export function Segmented<T extends string>({
  legend,
  value,
  options,
  onChange,
}: {
  legend: string
  value: T
  options: { value: T; label: string }[]
  onChange: (v: T) => void
}) {
  return (
    <fieldset className="inline-flex items-center gap-1 rounded-md bg-segment p-1">
      <legend className="sr-only">{legend}</legend>
      {options.map((o) => (
        <button
          key={o.value}
          type="button"
          aria-pressed={o.value === value}
          onClick={() => onChange(o.value)}
          className={cn(
            "h-8 rounded px-3 text-[13px] font-semibold whitespace-nowrap text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring",
            o.value === value && "bg-segment-active text-foreground shadow-sm"
          )}
        >
          {o.label}
        </button>
      ))}
    </fieldset>
  )
}

export const listClass = "flex flex-col divide-y overflow-hidden rounded-lg border bg-row"

/** A column header that sorts on click. */
export function SortHead<K extends string>({
  k,
  sort,
  dir,
  onSort,
  className,
  children,
}: {
  k: K
  sort: K
  dir: number
  onSort: (k: K) => void
  className?: string
  children: React.ReactNode
}) {
  const on = sort === k
  const Icon = on ? (dir === 1 ? ArrowUpIcon : ArrowDownIcon) : ChevronsUpDownIcon
  return (
    <TableHead className={className} aria-sort={on ? (dir === 1 ? "ascending" : "descending") : undefined}>
      <button
        type="button"
        onClick={() => onSort(k)}
        className={cn("inline-flex items-center gap-1 text-left whitespace-normal hover:text-foreground", on && "text-foreground")}
      >
        {children}
        <Icon className={cn("size-3 shrink-0", !on && "opacity-40")} />
      </button>
    </TableHead>
  )
}
