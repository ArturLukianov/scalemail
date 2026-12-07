import * as React from "react"
import { useNavigate } from "react-router"
import { ChevronsUpDownIcon, CircleUserIcon, KeyRoundIcon, LanguagesIcon, LogOutIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { useChangePassword, useLogout } from "@/api/auth"
import { ApiError, type Me } from "@/api/client"
import { FormDialog, FormField } from "@/components/form-dialog"
import { useToast } from "@/components/toast"
import { Input } from "@/components/ui/input"
import {
  Menu,
  MenuContent,
  MenuItem,
  MenuLabel,
  MenuRadioGroup,
  MenuRadioItem,
  MenuSeparator,
  MenuTrigger,
} from "@/components/ui/menu"
import { LANGS, LANGUAGES, useLanguage, type Lang } from "@/i18n"
import { errorText, passwordProblem } from "@/lib/auth"
import { cn } from "@/lib/utils"

/** The language choice as menu items; names are shown in their own language. */
function LanguageItems() {
  const { t } = useTranslation()
  const [lang, setLang] = useLanguage()
  return (
    <>
      <MenuLabel>{t("language.label")}</MenuLabel>
      <MenuRadioGroup value={lang} onValueChange={(v) => setLang(v as Lang)}>
        {LANGS.map((l) => (
          <MenuRadioItem key={l} value={l} lang={l} closeOnClick>
            {LANGUAGES[l].name}
          </MenuRadioItem>
        ))}
      </MenuRadioGroup>
    </>
  )
}

/** The signed-in user at the foot of the sidebar: language, change password and sign out. */
export function UserMenu({ me, expanded, itemClass }: { me: Me; expanded: boolean; itemClass: string }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const logout = useLogout()
  const [changing, setChanging] = React.useState(false)

  const signOut = () => logout.mutate(undefined, { onSettled: () => navigate("/login", { replace: true }) })

  return (
    <>
      <Menu>
        <MenuTrigger
          className={cn(itemClass, !expanded && "size-10 justify-center px-0")}
          aria-label={t("user.signedInAs", { name: me.name })}
          title={expanded ? undefined : me.name}
        >
          <CircleUserIcon />
          {expanded && (
            <>
              <span className="flex min-w-0 flex-1 flex-col text-left leading-tight">
                <span className="truncate">{me.name}</span>
                <span className="truncate text-xs font-normal text-muted-foreground">{t(`role.${me.role}`)}</span>
              </span>
              <ChevronsUpDownIcon className="text-muted-foreground" />
            </>
          )}
        </MenuTrigger>
        <MenuContent side={expanded ? "top" : "right"} align={expanded ? "start" : "end"}>
          {!expanded && (
            <>
              <MenuLabel>{me.name}</MenuLabel>
              <MenuSeparator />
            </>
          )}
          <LanguageItems />
          <MenuSeparator />
          <MenuItem onClick={() => setChanging(true)}>
            <KeyRoundIcon /> {t("user.changePassword")}
          </MenuItem>
          <MenuItem onClick={signOut}>
            <LogOutIcon /> {t("user.signOut")}
          </MenuItem>
        </MenuContent>
      </Menu>
      {changing && <ChangePasswordDialog name={me.name} onClose={() => setChanging(false)} />}
    </>
  )
}

/** The language choice on its own, where there is no user menu (no sign-in). */
export function LanguageMenu({ expanded, itemClass }: { expanded: boolean; itemClass: string }) {
  const { t } = useTranslation()
  const [lang] = useLanguage()
  const label = `${t("language.label")}: ${LANGUAGES[lang].name}`
  return (
    <Menu>
      <MenuTrigger
        className={cn(itemClass, !expanded && "size-10 justify-center px-0")}
        aria-label={label}
        title={expanded ? undefined : label}
      >
        <LanguagesIcon />
        {expanded && <span className="min-w-0 truncate">{LANGUAGES[lang].name}</span>}
      </MenuTrigger>
      <MenuContent side={expanded ? "top" : "right"} align={expanded ? "start" : "end"}>
        <LanguageItems />
      </MenuContent>
    </Menu>
  )
}

function ChangePasswordDialog({ name, onClose }: { name: string; onClose: () => void }) {
  const { t } = useTranslation()
  const change = useChangePassword()
  const toast = useToast()
  const [current, setCurrent] = React.useState("")
  const [next, setNext] = React.useState("")
  const [repeat, setRepeat] = React.useState("")
  const problem = passwordProblem(name, next, repeat)

  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && onClose()}
      title={t("user.changePassword")}
      icon={KeyRoundIcon}
      submitLabel={t("user.changePassword")}
      busy={change.isPending}
      canSubmit={!!current && !!next && next === repeat && !problem}
      error={
        change.isError
          ? change.error instanceof ApiError && change.error.status === 429
            ? t("user.tooManyAttempts")
            : errorText(change.error)
          : undefined
      }
      onSubmit={() =>
        change.mutate(
          { current_password: current, new_password: next },
          {
            onSuccess: () => {
              toast("success", t("user.passwordChanged"))
              onClose()
            },
          }
        )
      }
    >
      {/* Lets password managers tie the new password to the account. */}
      <input type="text" name="username" autoComplete="username" value={name} readOnly hidden />
      <FormField label={t("user.currentPassword")} htmlFor="pw-current">
        <Input id="pw-current" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
      </FormField>
      <FormField label={t("user.newPassword")} htmlFor="pw-new" error={problem}>
        <Input id="pw-new" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />
      </FormField>
      <FormField label={t("user.repeatNewPassword")} htmlFor="pw-repeat">
        <Input id="pw-repeat" type="password" autoComplete="new-password" value={repeat} onChange={(e) => setRepeat(e.target.value)} />
      </FormField>
    </FormDialog>
  )
}
