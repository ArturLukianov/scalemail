import * as React from "react"
import { Navigate, useNavigate, useSearchParams } from "react-router"
import { LoaderCircleIcon, LogInIcon, TriangleAlertIcon } from "lucide-react"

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
    <main className="flex min-h-svh flex-col items-center justify-center bg-background px-4">
      <Logo className="mb-5 size-32" />
      <form
        className="flex w-full max-w-[350px] flex-col gap-6"
        aria-label="Sign in"
        onSubmit={(e) => {
          e.preventDefault()
          login.mutate({ name: name.trim(), password }, { onSuccess: () => navigate(next, { replace: true }) })
        }}
      >
        <div className="flex flex-col gap-2 text-center">
          <h1 className="text-3xl font-bold">
            Sign in to <span className="text-[#15803d] dark:text-[#4ade80]">Scalemail</span>
          </h1>
          <p className="text-balance text-muted-foreground">Enter your user name and password</p>
        </div>
        {login.isError && (
          <p role="alert" className="flex items-center gap-2 rounded-md bg-tone-red-bg p-4 text-sm text-tone-red">
            <TriangleAlertIcon className="size-4 shrink-0" />
            {loginError(login.error)}
          </p>
        )}
        <div className="grid gap-4">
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
          <Button type="submit" className="w-full" disabled={login.isPending || !name.trim() || !password}>
            {login.isPending ? <LoaderCircleIcon className="animate-spin" /> : <LogInIcon />} Sign in
          </Button>
        </div>
      </form>
    </main>
  )
}
