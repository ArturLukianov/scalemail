import type { Disposition, QuarantineState, Severity } from "@/api/client"
import { cn } from "@/lib/utils"

const base =
  "inline-flex h-5 shrink-0 items-center gap-1 rounded-md border px-1.5 text-[11px] font-medium whitespace-nowrap"

const DISP: Record<Disposition, string> = {
  accept: "border-disp-accept/40 bg-disp-accept/10 text-disp-accept",
  tag: "border-disp-tag/50 bg-disp-tag/10 text-disp-tag",
  quarantine: "border-disp-quarantine/50 bg-disp-quarantine/10 text-disp-quarantine",
  reject: "border-disp-reject/50 bg-disp-reject/10 text-disp-reject",
  tempfail: "border-disp-tempfail/50 bg-disp-tempfail/10 text-disp-tempfail",
}

export function DispositionBadge({ value, className }: { value: Disposition; className?: string }) {
  return <span className={cn(base, DISP[value] ?? "", className)}>{value}</span>
}

const SEV: Record<Severity, string> = {
  info: "border-sev-info/40 text-sev-info",
  notice: "border-sev-notice/40 text-sev-notice",
  warning: "border-sev-warning/50 text-sev-warning",
  error: "border-sev-error/50 text-sev-error",
  critical: "border-sev-critical/50 bg-sev-critical/10 text-sev-critical",
}

export function SeverityBadge({ value, className }: { value?: Severity; className?: string }) {
  if (!value) return <span className="text-muted-foreground">—</span>
  return <span className={cn(base, "font-mono uppercase", SEV[value] ?? "", className)}>{value}</span>
}

export function StateBadge({ value }: { value: QuarantineState }) {
  if (value === "none") return null
  const cls =
    value === "held"
      ? "border-disp-quarantine/50 text-disp-quarantine"
      : value === "released"
        ? "border-disp-accept/40 text-disp-accept"
        : "border-border text-muted-foreground line-through"
  return <span className={cn(base, cls)}>{value}</span>
}

export function DirectionBadge({ value }: { value: string }) {
  return (
    <span className={cn(base, "border-border text-muted-foreground")}>
      {value === "outbound" ? "out" : "in"}
    </span>
  )
}
