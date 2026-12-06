import { WINDOWS, type Window } from "@/api/client"
import { cn } from "@/lib/utils"

const LABEL: Record<Window, string> = { "1h": "1 hour", "24h": "24 hours", "7d": "7 days", "30d": "30 days" }

/** The statistics window as a segmented control. */
export function WindowPicker({ value, onChange }: { value: Window; onChange: (w: Window) => void }) {
  return (
    <fieldset className="inline-flex items-center gap-1 rounded-md bg-segment p-1">
      <legend className="sr-only">Time window</legend>
      {WINDOWS.map((w) => (
        <button
          key={w}
          type="button"
          aria-pressed={w === value}
          onClick={() => onChange(w)}
          className={cn(
            "h-8 rounded px-3 text-[13px] font-semibold whitespace-nowrap text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring",
            w === value && "bg-segment-active text-foreground shadow-sm"
          )}
        >
          {LABEL[w]}
        </button>
      ))}
    </fieldset>
  )
}
