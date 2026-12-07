import { StrictMode } from "react"
import { createRoot } from "react-dom/client"
import { QueryClient, QueryClientProvider } from "@tanstack/react-query"
import { CSPProvider } from "@base-ui/react/csp-provider"

import "./index.css"
// Before anything renders: picks the language and sets <html lang>.
import "@/i18n"

import { ApiError } from "@/api/client"
import { ThemeProvider } from "@/components/theme"
import { ToastProvider } from "@/components/toast"

import App from "./App"

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      staleTime: 10_000,
      // 4xx answers will not change on retry.
      retry: (n, err) => !(err instanceof ApiError && err.status < 500) && n < 2,
      refetchOnWindowFocus: false,
    },
  },
})

createRoot(document.getElementById("root")!).render(
  <StrictMode>
    {/* Base UI would add <style> elements for ScrollArea and Select, which the
        gateway's CSP blocks; the rule they carry is in index.css instead. */}
    <CSPProvider disableStyleElements>
    <ThemeProvider>
      <QueryClientProvider client={queryClient}>
        <ToastProvider>
          <App />
        </ToastProvider>
      </QueryClientProvider>
    </ThemeProvider>
    </CSPProvider>
  </StrictMode>
)
