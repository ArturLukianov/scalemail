import * as React from "react"
import { Navigate, useNavigate, useSearchParams } from "react-router"
import { LogInIcon } from "lucide-react"

import { useLogin, useMe } from "@/api/auth"
import { ApiError } from "@/api/client"
import { FormField } from "@/components/form-dialog"
import { Logo } from "@/components/layout"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { safeNext } from "@/lib/auth"

function loginError(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 401) return "Wrong user name or password"
    if (e.status === 429) return "Too many failed attempts. Try again later"
    return e.message
  }
  return e instanceof Error ? e.message : String(e)
}

export function LoginPage() {
  const [params] = useSearchParams()
  const next = safeNext(params.get("next"))
  const navigate = useNavigate()
  const { me } = useMe()
  const login = useLogin()
  const [name, setName] = React.useState("")
  const [password, setPassword] = React.useState("")

  React.useEffect(() => {
    document.title = "Sign in · Scalemail"
  }, [])

  // Signed in already, or no login (auth mode none).
  if (me && !login.isPending) return <Navigate to={next} replace />

  return (
    <main className="flex min-h-svh items-center justify-center bg-background px-4">
      <form
        className="flex w-full max-w-sm flex-col gap-5 rounded-lg border bg-card p-7"
        aria-label="Sign in"
        onSubmit={(e) => {
          e.preventDefault()
          login.mutate({ name: name.trim(), password }, { onSuccess: () => navigate(next, { replace: true }) })
        }}
      >
        <div className="flex items-center gap-2.5">
          <Logo className="size-7" />
          <span className="text-xl font-semibold tracking-tight text-[#15803d] dark:text-[#4ade80]">Scalemail</span>
        </div>
        <FormField label="User name" htmlFor="login-name">
          <Input
            id="login-name"
            name="username"
            autoComplete="username"
            required
            value={name}
            onChange={(e) => setName(e.target.value)}
          />
        </FormField>
        <FormField label="Password" htmlFor="login-password">
          <Input
            id="login-password"
            name="password"
            type="password"
            autoComplete="current-password"
            required
            value={password}
            onChange={(e) => setPassword(e.target.value)}
          />
        </FormField>
        {login.isError && (
          <p role="alert" className="text-sm text-tone-red">
            {loginError(login.error)}
          </p>
        )}
        <Button type="submit" disabled={login.isPending || !name.trim() || !password}>
          <LogInIcon /> Sign in
        </Button>
      </form>
    </main>
  )
}
