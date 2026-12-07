import { useTranslation } from "react-i18next"

import type { Technique } from "@/api/client"
import { Chip } from "@/components/badges"
import { TECHNIQUES } from "@/lib/techniques"
import { cn } from "@/lib/utils"

export function TechniqueChip({ value, className }: { value: Technique; className?: string }) {
  const { t } = useTranslation()
  const tech = TECHNIQUES[value]
  if (!tech) return null
  return (
    <Chip tone={tech.tone} className={cn("h-5 px-1.5 text-[11px]", className)}>
      <tech.icon className="size-3" />
      {t(`technique.${value}`)}
    </Chip>
  )
}
