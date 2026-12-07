import type { Technique } from "@/api/client"
import { Chip } from "@/components/badges"
import { TECHNIQUES } from "@/lib/techniques"
import { cn } from "@/lib/utils"

export function TechniqueChip({ value, className }: { value: Technique; className?: string }) {
  const t = TECHNIQUES[value]
  if (!t) return null
  return (
    <Chip tone={t.tone} className={cn("h-5 px-1.5 text-[11px]", className)}>
      <t.icon className="size-3" />
      {t.label}
    </Chip>
  )
}
