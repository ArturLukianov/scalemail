import * as React from "react"
import { XIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { cn } from "@/lib/utils"

/**
 * A list of short values (domain names) as removable chips with a text
 * field. Enter, comma, space or leaving the field adds what was typed; a
 * pasted list is split on commas and white space; Backspace in the empty
 * field removes the last chip. invalid(value) marks a chip in red with its
 * reason as the tooltip.
 */
export function ChipInput({
  values,
  onChange,
  invalid,
  placeholder,
  label,
  max,
  className,
  "aria-invalid": ariaInvalid,
}: {
  values: string[]
  onChange: (values: string[]) => void
  invalid?: (value: string) => string | null
  placeholder?: string
  label: string
  max?: number
  className?: string
  "aria-invalid"?: boolean
}) {
  const { t } = useTranslation()
  const [text, setText] = React.useState("")

  const add = (raw: string) => {
    const next = [...values]
    for (const part of raw.split(/[\s,;]+/)) {
      const v = part.trim().toLowerCase().replace(/\.$/, "")
      if (v && !next.includes(v)) next.push(v)
    }
    if (next.length !== values.length) onChange(next)
    setText("")
  }

  return (
    // A label, so that a click anywhere in the box focuses the text field.
    <label
      className={cn(
        "flex min-h-10 w-full flex-wrap items-center gap-1.5 rounded-md border border-input bg-field px-2 py-1.5 transition-colors hover:border-nav-border focus-within:border-ring focus-within:ring-2 focus-within:ring-ring/30",
        ariaInvalid && "border-tone-red",
        className
      )}
    >
      <ul className="contents" aria-label={t("chips.entered", { label })}>
        {values.map((v) => {
          const problem = invalid?.(v) ?? null
          return (
            <li
              key={v}
              title={problem ?? v}
              className={cn(
                "inline-flex h-6 max-w-full items-center gap-1 rounded-md pr-1 pl-2 font-mono text-xs",
                problem ? "bg-tone-red-bg text-tone-red" : "bg-secondary text-secondary-foreground"
              )}
            >
              <span className="truncate">{v}</span>
              <button
                type="button"
                aria-label={t("chips.remove", { value: v })}

                className="rounded text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
                onClick={(e) => {
                  e.preventDefault()
                  onChange(values.filter((x) => x !== v))
                }}
              >
                <XIcon className="size-3.5" />
              </button>
            </li>
          )
        })}
      </ul>
      <input
        value={text}
        aria-label={label}
        placeholder={values.length ? undefined : placeholder}
        disabled={max !== undefined && values.length >= max}
        className="h-7 min-w-32 flex-1 bg-transparent px-1 font-mono text-sm outline-none placeholder:font-sans placeholder:text-muted-foreground"
        onChange={(e) => {
          const v = e.target.value
          if (/[\s,;]/.test(v)) add(v)
          else setText(v)
        }}
        onKeyDown={(e) => {
          if (e.key === "Enter") {
            e.preventDefault()
            add(text)
          } else if (e.key === "Backspace" && !text && values.length) {
            onChange(values.slice(0, -1))
          }
        }}
        onBlur={() => text && add(text)}
      />
    </label>
  )
}
