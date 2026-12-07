import type * as React from "react"
import {
  ArchiveIcon,
  ArrowDownLeftIcon,
  ArrowUpRightIcon,
  BanIcon,
  CheckIcon,
  ClockIcon,
  TagIcon,
} from "lucide-react"

import type { Disposition, QuarantineState, Severity } from "@/api/client"
import { DISP_TONE, SEV_TONE, TONE, TONE_FILL, TONE_TEXT, type Tone } from "@/lib/tones"
import { cn } from "@/lib/utils"

// Status chips: a tinted background with saturated text, no border, 6 px
// radius. Each status maps to one tone so that colour means the same thing
// on every page.

export function Chip({
  tone,
  className,
  children,
  title,
}: {
  tone: Tone
  className?: string
  children: React.ReactNode
  title?: string
}) {
  return (
    <span
      title={title}
      className={cn(
        "inline-flex h-6 shrink-0 items-center gap-1 rounded-md px-2 text-xs font-medium whitespace-nowrap",
        TONE[tone],
        className
      )}
    >
      {children}
    </span>
  )
}

const DISP_ICON: Record<string, React.ComponentType<{ className?: string }>> = {
  accept: CheckIcon,
  tag: TagIcon,
  quarantine: ArchiveIcon,
  reject: BanIcon,
  tempfail: ClockIcon,
}

export function DispositionBadge({ value, className }: { value: Disposition; className?: string }) {
  const DispIcon = DISP_ICON[value]
  return (
    <Chip tone={DISP_TONE[value] ?? "gray"} className={cn("capitalize", className)}>
      {DispIcon && <DispIcon className="size-3" />}
      {value}
    </Chip>
  )
}

export function SeverityBadge({ value, className }: { value?: Severity; className?: string }) {
  if (!value) return <span className="text-muted-foreground">-</span>
  return (
    <Chip tone={SEV_TONE[value] ?? "gray"} className={cn("capitalize", className)}>
      {value}
    </Chip>
  )
}

export function StateBadge({ value }: { value: QuarantineState }) {
  if (value === "none") return null
  if (value === "held") return <Chip tone="amber">held</Chip>
  if (value === "released") return <Chip tone="green">released</Chip>
  return (
    <Chip tone="gray" className="line-through">
      {value}
    </Chip>
  )
}

export function DirectionBadge({ value }: { value: string }) {
  return (
    <Chip tone={value === "outbound" ? "blue" : "gray"} className="gap-0.5 px-1.5 font-mono text-[11px]" title={value}>
      {value === "outbound" ? <ArrowUpRightIcon className="size-3" /> : <ArrowDownLeftIcon className="size-3" />}
      {value === "outbound" ? "out" : "in"}
    </Chip>
  )
}

/** A small coloured dot plus label, for health and run status. */
export function StatusDot({ tone, children }: { tone: Tone; children: React.ReactNode }) {
  return (
    <span className={cn("inline-flex items-center gap-2", TONE_TEXT[tone])}>
      <span className={cn("size-2 shrink-0 rounded-full ring-2 ring-current/25", TONE_FILL[tone])} />
      {children}
    </span>
  )
}
