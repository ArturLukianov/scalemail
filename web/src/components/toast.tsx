import * as React from "react"
import { CircleCheckIcon, OctagonXIcon, XIcon } from "lucide-react"

import { cn } from "@/lib/utils"

// A small replacement for sonner: sonner injects its stylesheet with a
// <style> element at import time, which the gateway's Content-Security-Policy
// (style-src 'self') blocks.

interface Toast {
  id: number
  kind: "success" | "error"
  text: string
}

type Push = (kind: Toast["kind"], text: string) => void

const ToastContext = React.createContext<Push>(() => {})

export function useToast(): Push {
  return React.useContext(ToastContext)
}

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = React.useState<Toast[]>([])
  const next = React.useRef(1)

  const dismiss = React.useCallback((id: number) => {
    setToasts((ts) => ts.filter((t) => t.id !== id))
  }, [])

  const push = React.useCallback<Push>(
    (kind, text) => {
      const id = next.current++
      setToasts((ts) => [...ts.slice(-3), { id, kind, text }])
      window.setTimeout(() => dismiss(id), kind === "error" ? 8000 : 4000)
    },
    [dismiss]
  )

  return (
    <ToastContext.Provider value={push}>
      {children}
      <div
        aria-live="polite"
        className="pointer-events-none fixed right-4 bottom-4 z-[100] flex w-80 flex-col gap-2"
      >
        {toasts.map((t) => (
          <div
            key={t.id}
            role={t.kind === "error" ? "alert" : "status"}
            className={cn(
              "pointer-events-auto flex items-start gap-2 rounded-lg border bg-popover p-3 text-sm text-popover-foreground shadow-lg animate-in fade-in-0 slide-in-from-bottom-2",
              t.kind === "error" && "border-destructive/50"
            )}
          >
            {t.kind === "success" ? (
              <CircleCheckIcon className="mt-0.5 size-4 shrink-0 text-disp-accept" />
            ) : (
              <OctagonXIcon className="mt-0.5 size-4 shrink-0 text-destructive" />
            )}
            <span className="flex-1 break-words">{t.text}</span>
            <button
              type="button"
              className="text-muted-foreground hover:text-foreground"
              onClick={() => dismiss(t.id)}
              aria-label="Dismiss"
            >
              <XIcon className="size-4" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  )
}
