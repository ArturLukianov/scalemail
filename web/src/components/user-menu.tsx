import * as React from "react"
import { useNavigate } from "react-router"
import { ChevronsUpDownIcon, CircleUserIcon, KeyRoundIcon, LogOutIcon } from "lucide-react"

import { useChangePassword, useLogout } from "@/api/auth"
import { ApiError, type Me } from "@/api/client"
import { FormDialog, FormField } from "@/components/form-dialog"
import { useToast } from "@/components/toast"
import { Input } from "@/components/ui/input"
import { Menu, MenuContent, MenuItem, MenuLabel, MenuSeparator, MenuTrigger } from "@/components/ui/menu"
import { errorText, passwordProblem, ROLE_LABEL } from "@/lib/auth"
import { cn } from "@/lib/utils"

/** The signed-in user at the foot of the sidebar, with change password and sign out. */
export function UserMenu({ me, expanded, itemClass }: { me: Me; expanded: boolean; itemClass: string }) {
  const navigate = useNavigate()
  const logout = useLogout()
  const [changing, setChanging] = React.useState(false)

  const signOut = () => logout.mutate(undefined, { onSettled: () => navigate("/login", { replace: true }) })

  return (
    <>
      <Menu>
        <MenuTrigger
          className={cn(itemClass, !expanded && "size-10 justify-center px-0")}
          aria-label={`Signed in as ${me.name}`}
          title={expanded ? undefined : me.name}
        >
          <CircleUserIcon />
          {expanded && (
            <>
              <span className="flex min-w-0 flex-1 flex-col text-left leading-tight">
                <span className="truncate">{me.name}</span>
                <span className="truncate text-xs font-normal text-muted-foreground">{ROLE_LABEL[me.role]}</span>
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
          <MenuItem onClick={() => setChanging(true)}>
            <KeyRoundIcon /> Change password
          </MenuItem>
          <MenuItem onClick={signOut}>
            <LogOutIcon /> Sign out
          </MenuItem>
        </MenuContent>
      </Menu>
      {changing && <ChangePasswordDialog name={me.name} onClose={() => setChanging(false)} />}
    </>
  )
}

function ChangePasswordDialog({ name, onClose }: { name: string; onClose: () => void }) {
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
      title="Change password"
      icon={KeyRoundIcon}
      submitLabel="Change password"
      busy={change.isPending}
      canSubmit={!!current && !!next && next === repeat && !problem}
      error={change.isError ? (change.error instanceof ApiError && change.error.status === 429 ? "Too many failed attempts. Try again later" : errorText(change.error)) : undefined}
      onSubmit={() =>
        change.mutate(
          { current_password: current, new_password: next },
          {
            onSuccess: () => {
              toast("success", "Password changed.")
              onClose()
            },
          }
        )
      }
    >
      {/* Lets password managers tie the new password to the account. */}
      <input type="text" name="username" autoComplete="username" value={name} readOnly hidden />
      <FormField label="Current password" htmlFor="pw-current">
        <Input id="pw-current" type="password" autoComplete="current-password" value={current} onChange={(e) => setCurrent(e.target.value)} />
      </FormField>
      <FormField label="New password" htmlFor="pw-new" error={problem}>
        <Input id="pw-new" type="password" autoComplete="new-password" value={next} onChange={(e) => setNext(e.target.value)} />
      </FormField>
      <FormField label="Repeat new password" htmlFor="pw-repeat">
        <Input id="pw-repeat" type="password" autoComplete="new-password" value={repeat} onChange={(e) => setRepeat(e.target.value)} />
      </FormField>
    </FormDialog>
  )
}
