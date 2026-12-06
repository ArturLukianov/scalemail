import { CopyButton } from "@/components/copy-button"
import { containsUrl, defangDomain, defangText, defangUrl } from "@/lib/defang"
import { cn } from "@/lib/utils"

// Everything rendered here comes from a message and is attacker-controlled.
// It is passed to React as a text child, never as markup and never as an
// href: React escapes it, and nothing becomes clickable.

export function DefangedUrl({ value, className }: { value: string; className?: string }) {
  return (
    <span className={cn("inline-flex min-w-0 items-start gap-1", className)}>
      <span className="font-mono break-all">{defangUrl(value)}</span>
      <CopyButton value={value} />
    </span>
  )
}

export function DefangedDomain({ value, className }: { value: string; className?: string }) {
  return (
    <span className={cn("inline-flex min-w-0 items-start gap-1", className)}>
      <span className="font-mono break-all">{defangDomain(value)}</span>
      <CopyButton value={value} />
    </span>
  )
}

/** Free text that may contain URLs: defanged, with a copy button if it changed. */
export function DefangedText({
  value,
  className,
  copy = true,
}: {
  value: string
  className?: string
  copy?: boolean
}) {
  const has = containsUrl(value)
  return (
    <span className={cn("inline-flex min-w-0 items-start gap-1", className)}>
      <span className="break-words whitespace-pre-wrap">{has ? defangText(value) : value}</span>
      {has && copy && <CopyButton value={value} />}
    </span>
  )
}
