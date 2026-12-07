import type * as React from "react"
import {
  ArchiveIcon,
  ArrowDownLeftIcon,
  ArrowUpRightIcon,
  BanIcon,
  CheckIcon,
  ClockIcon,
  CrosshairIcon,
  EyeIcon,
  TagIcon,
} from "lucide-react"
import { useTranslation } from "react-i18next"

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

/** Upper-cases the first letter only ("Временный отказ", not "Временный Отказ"). */
function Cap({ children }: { children: React.ReactNode }) {
  return <span className="inline-block first-letter:uppercase">{children}</span>
}

export function DispositionBadge({ value, className }: { value: Disposition; className?: string }) {
  const { t } = useTranslation()
  const DispIcon = DISP_ICON[value]
  return (
    <Chip tone={DISP_TONE[value] ?? "gray"} className={className}>
      {DispIcon && <DispIcon className="size-3" />}
      <Cap>{t(`disposition.${value}`, { defaultValue: value })}</Cap>
    </Chip>
  )
}

export function SeverityBadge({ value, className }: { value?: Severity; className?: string }) {
  const { t } = useTranslation()
  if (!value) return <span className="text-muted-foreground">-</span>
  return (
    <Chip tone={SEV_TONE[value] ?? "gray"} className={className}>
      <Cap>{t(`severity.${value}`, { defaultValue: value })}</Cap>
    </Chip>
  )
}

export function StateBadge({ value }: { value: QuarantineState }) {
  const { t } = useTranslation()
  if (value === "none") return null
  if (value === "held") return <Chip tone="amber">{t("state.held")}</Chip>
  if (value === "released") return <Chip tone="green">{t("state.released")}</Chip>
  return (
    <Chip tone="gray" className="line-through">
      {t(`state.${value}`, { defaultValue: value })}
    </Chip>
  )
}

export function DirectionBadge({ value }: { value: string }) {
  const { t } = useTranslation()
  const out = value === "outbound"
  return (
    <Chip
      tone={out ? "blue" : "gray"}
      className="gap-0.5 px-1.5 font-mono text-[11px]"
      title={out ? t("direction.outbound") : t("direction.inbound")}
    >
      {out ? <ArrowUpRightIcon className="size-3" /> : <ArrowDownLeftIcon className="size-3" />}
      {out ? t("direction.out") : t("direction.in")}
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

/** The instance runs in policy.mode monitor: verdicts are recorded, not carried out. */
export function MonitorBadge({ className }: { className?: string }) {
  const { t } = useTranslation()
  return (
    <Chip tone="blue" className={className} title={t("collect.monitorTitle")}>
      <EyeIcon className="size-3" />
      {t("collect.monitor")}
    </Chip>
  )
}

/** A would-be block that monitor mode delivered. */
export function DeliveredBadge() {
  const { t } = useTranslation()
  return (
    <Chip tone="blue" className="px-1.5" title={t("collect.deliveredTitle")}>
      <EyeIcon className="size-3" />
      <span className="sr-only">{t("collect.delivered")}</span>
    </Chip>
  )
}

/** Every recipient was a trap address. */
export function TrapBadge() {
  const { t } = useTranslation()
  return (
    <Chip tone="purple" className="h-5 px-1.5" title={t("collect.trapTitle")}>
      <CrosshairIcon className="size-3" />
      {t("collect.trap")}
    </Chip>
  )
}
