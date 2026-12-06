import * as React from "react"
import { MonitorIcon, MoonIcon, SunIcon } from "lucide-react"

import { Button } from "@/components/ui/button"

// public/theme.js applies the stored theme before the first paint; it is a
// separate file because the Content-Security-Policy forbids inline scripts.
// Keep the key and the logic in step with it.
const STORAGE_KEY = "mailgate-theme"

export type Theme = "light" | "dark" | "system"

interface ThemeState {
  theme: Theme
  resolved: "light" | "dark"
  setTheme: (t: Theme) => void
}

const ThemeContext = React.createContext<ThemeState | null>(null)

function systemDark(): boolean {
  return typeof window.matchMedia === "function" && window.matchMedia("(prefers-color-scheme: dark)").matches
}

function stored(): Theme {
  try {
    const t = localStorage.getItem(STORAGE_KEY)
    if (t === "light" || t === "dark" || t === "system") return t
  } catch {
    // storage disabled
  }
  return "system"
}

export function ThemeProvider({ children }: { children: React.ReactNode }) {
  const [theme, setThemeState] = React.useState<Theme>(stored)
  const [dark, setDark] = React.useState(systemDark)

  React.useEffect(() => {
    if (typeof window.matchMedia !== "function") return
    const mq = window.matchMedia("(prefers-color-scheme: dark)")
    const on = () => setDark(mq.matches)
    mq.addEventListener("change", on)
    return () => mq.removeEventListener("change", on)
  }, [])

  const resolved = theme === "system" ? (dark ? "dark" : "light") : theme

  React.useEffect(() => {
    document.documentElement.classList.toggle("dark", resolved === "dark")
    document.documentElement.style.colorScheme = resolved
  }, [resolved])

  const setTheme = React.useCallback((t: Theme) => {
    setThemeState(t)
    try {
      localStorage.setItem(STORAGE_KEY, t)
    } catch {
      // storage disabled
    }
  }, [])

  const value = React.useMemo(() => ({ theme, resolved, setTheme }), [theme, resolved, setTheme])
  return <ThemeContext.Provider value={value}>{children}</ThemeContext.Provider>
}

export function useTheme(): ThemeState {
  const ctx = React.useContext(ThemeContext)
  if (!ctx) throw new Error("useTheme outside ThemeProvider")
  return ctx
}

const NEXT: Record<Theme, Theme> = { light: "dark", dark: "system", system: "light" }

export function ThemeToggle() {
  const { theme, setTheme } = useTheme()
  const Icon = theme === "light" ? SunIcon : theme === "dark" ? MoonIcon : MonitorIcon
  return (
    <Button
      variant="ghost"
      size="icon-sm"
      onClick={() => setTheme(NEXT[theme])}
      title={`Theme: ${theme} (click for ${NEXT[theme]})`}
      aria-label={`Theme: ${theme}`}
    >
      <Icon />
    </Button>
  )
}
