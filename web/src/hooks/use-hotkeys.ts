import * as React from "react"

type Handlers = Partial<Record<"j" | "k" | "Enter" | "Escape", (e: KeyboardEvent) => void>>

function typingInto(target: EventTarget | null): boolean {
  if (!(target instanceof HTMLElement)) return false
  if (target.isContentEditable) return true
  const tag = target.tagName
  return tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT"
}

/**
 * Page-level keys: j/k move in a list, Enter opens, Escape goes back. Keys
 * are ignored while the user types in a field, while a dialog or menu is
 * open (those handle Escape themselves) and with modifier keys held.
 */
export function useHotkeys(handlers: Handlers, enabled = true) {
  const ref = React.useRef(handlers)
  React.useEffect(() => {
    ref.current = handlers
  })

  React.useEffect(() => {
    if (!enabled) return
    const onKey = (e: KeyboardEvent) => {
      if (e.defaultPrevented || e.altKey || e.ctrlKey || e.metaKey) return
      if (typingInto(e.target)) return
      if (document.querySelector('[role="dialog"], [role="alertdialog"], [role="menu"], [role="listbox"]')) return
      // Enter on a focused button or link must keep its own meaning.
      if (e.key === "Enter" && e.target instanceof HTMLElement && e.target.closest("button, a")) return
      const h = ref.current[e.key as keyof Handlers]
      if (h) {
        e.preventDefault()
        h(e)
      }
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [enabled])
}
