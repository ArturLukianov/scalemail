import { WINDOWS, type Window } from "@/api/client"
import { Button } from "@/components/ui/button"

export function WindowPicker({ value, onChange }: { value: Window; onChange: (w: Window) => void }) {
  return (
    <fieldset className="inline-flex rounded-lg border p-0.5">
      <legend className="sr-only">Time window</legend>
      {WINDOWS.map((w) => (
        <Button
          key={w}
          size="xs"
          variant={w === value ? "secondary" : "ghost"}
          aria-pressed={w === value}
          onClick={() => onChange(w)}
          className="font-mono"
        >
          {w}
        </Button>
      ))}
    </fieldset>
  )
}
