import * as React from "react"
import { Navigate, useNavigate, useSearchParams } from "react-router"
import { LoaderCircleIcon, LogInIcon, TriangleAlertIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { useLogin, useMe } from "@/api/auth"
import { ApiError } from "@/api/client"
import { FormField } from "@/components/form-dialog"
import { Logo } from "@/components/layout"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import i18n, { LANGS, LANGUAGES, useLanguage, type Lang } from "@/i18n"
import { rich, slot } from "@/i18n/rich"
import { safeNext } from "@/lib/auth"

function loginError(e: unknown): string {
  if (e instanceof ApiError) {
    if (e.status === 401) return i18n.t("login.wrong")
    if (e.status === 429) return i18n.t("user.tooManyAttempts")
    return e.message
  }
  return e instanceof Error ? e.message : String(e)
}

/** A plain select at the foot of the page; each language in its own name. */
function LanguageSelect() {
  const { t } = useTranslation()
  const [lang, setLang] = useLanguage()
  return (
    <select
      aria-label={t("language.label")}
      value={lang}
      onChange={(e) => setLang(e.target.value as Lang)}
      className="h-7 cursor-pointer rounded-md bg-transparent px-1.5 text-xs text-muted-foreground outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring"
    >
      {LANGS.map((l) => (
        <option key={l} value={l} lang={l}>
          {LANGUAGES[l].name}
        </option>
      ))}
    </select>
  )
}

export function LoginPage() {
  const { t } = useTranslation()
  const [params] = useSearchParams()
  const next = safeNext(params.get("next"))
  const navigate = useNavigate()
  const { me } = useMe()
  const login = useLogin()
  const [name, setName] = React.useState("")
  const [password, setPassword] = React.useState("")

  const docTitle = t("login.docTitle")
  React.useEffect(() => {
    document.title = `${docTitle} · Scalemail`
  }, [docTitle])

  // Signed in already, or no login (auth mode none).
  if (me && !login.isPending) return <Navigate to={next} replace />

  return (
    <main className="relative flex min-h-svh flex-col items-center justify-center bg-background px-4 pb-12">
      <Logo className="mb-5 size-32" />
      <form
        className="flex w-full max-w-[350px] flex-col gap-6"
        aria-label={t("login.signIn")}
        onSubmit={(e) => {
          e.preventDefault()
          login.mutate({ name: name.trim(), password }, { onSuccess: () => navigate(next, { replace: true }) })
        }}
      >
        <div className="flex flex-col gap-2 text-center">
          <h1 className="text-3xl font-bold text-balance">
            {rich(t("login.title", { brand: slot("b") }), {
              b: <span className="text-[#15803d] dark:text-[#4ade80]">Scalemail</span>,
            })}
          </h1>
          <p className="text-balance text-muted-foreground">{t("login.subtitle")}</p>
        </div>
        {login.isError && (
          <p role="alert" className="flex items-center gap-2 rounded-md bg-tone-red-bg p-4 text-sm text-tone-red">
            <TriangleAlertIcon className="size-4 shrink-0" />
            {loginError(login.error)}
          </p>
        )}
        <div className="grid gap-4">
          <FormField label={t("login.userName")} htmlFor="login-name">
            <Input
              id="login-name"
              name="username"
              autoComplete="username"
              required
              value={name}
              onChange={(e) => setName(e.target.value)}
            />
          </FormField>
          <FormField label={t("login.password")} htmlFor="login-password">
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
            {login.isPending ? <LoaderCircleIcon className="animate-spin" /> : <LogInIcon />} {t("login.signIn")}
          </Button>
        </div>
      </form>
      <div className="absolute bottom-4">
        <LanguageSelect />
      </div>

    </main>
  )
}
