import * as React from "react"
import { CheckIcon, CircleXIcon, XIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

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
  const { t: tr } = useTranslation()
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
      <div aria-live="polite" className="pointer-events-none fixed right-5 bottom-5 z-[100] flex w-[26rem] flex-col gap-2">
        {toasts.map((t) => (
          <div
            key={t.id}
            role={t.kind === "error" ? "alert" : "status"}
            className="pointer-events-auto flex items-start gap-3 rounded-lg border bg-popover p-4 text-popover-foreground shadow-[0_10px_30px_rgba(0,0,0,0.35)] animate-in fade-in-0 slide-in-from-bottom-2"
          >
            {t.kind === "success" ? (
              <CheckIcon className="size-5 shrink-0 text-tone-green" strokeWidth={2.5} />
            ) : (
              <CircleXIcon className="size-5 shrink-0 text-tone-red" strokeWidth={2.25} />
            )}
            <div className="flex min-w-0 flex-1 flex-col gap-1">
              <span className="text-sm font-semibold">{t.kind === "success" ? tr("toast.done") : tr("toast.failed")}</span>
              <span className="text-sm break-words text-muted-foreground">{t.text}</span>
            </div>
            <button
              type="button"
              className="text-muted-foreground hover:text-foreground"
              onClick={() => dismiss(t.id)}
              aria-label={tr("toast.dismiss")}

            >
              <XIcon className="size-4" />
            </button>
          </div>
        ))}
      </div>
    </ToastContext.Provider>
  )
}
