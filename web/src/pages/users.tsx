import * as React from "react"
import { KeyRoundIcon, Trash2Icon, UserCheckIcon, UserCogIcon, UserPlusIcon, UsersIcon, UserXIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { useMe, useUserAction, useUsers, type UserAction } from "@/api/auth"
import { ROLES, type Role, type User } from "@/api/client"
import { Chip, StatusDot } from "@/components/badges"
import { Confirm } from "@/components/confirm"
import { RefreshButton } from "@/components/filters"
import { FormDialog, FormField } from "@/components/form-dialog"
import { Page, PageHeader } from "@/components/page"
import { EmptyState, ErrorState, LoadingRows } from "@/components/states"
import { useToast } from "@/components/toast"
import { Button } from "@/components/ui/button"
import { Input } from "@/components/ui/input"
import { Table, TableBody, TableCell, TableHead, TableHeader, TableRow } from "@/components/ui/table"
import { errorText, passwordProblem } from "@/lib/auth"
import { fmtDateTime, fmtRelative } from "@/lib/format"
import type { Tone } from "@/lib/tones"
import { cn } from "@/lib/utils"

const ROLE_TONE: Record<Role, Tone> = { admin: "purple", operator: "blue", observer: "gray" }

function RoleChip({ role }: { role: Role }) {
  const { t } = useTranslation()
  return <Chip tone={ROLE_TONE[role]}>{t(`role.${role}`)}</Chip>
}

/** The three roles as a segmented control. */
function RolePicker({ value, onChange }: { value: Role; onChange: (r: Role) => void }) {
  const { t } = useTranslation()
  return (
    <fieldset className="inline-flex flex-wrap items-center gap-1 self-start rounded-md bg-segment p-1">
      <legend className="sr-only">{t("users.role")}</legend>
      {ROLES.map((r) => (
        <button
          key={r}
          type="button"
          aria-pressed={r === value}
          onClick={() => onChange(r)}
          className={cn(
            "h-8 rounded px-3 text-[13px] font-semibold whitespace-nowrap text-muted-foreground transition-colors outline-none hover:text-foreground focus-visible:ring-2 focus-visible:ring-ring",
            r === value && "bg-segment-active text-foreground shadow-sm"
          )}
        >
          {t(`role.${r}`)}
        </button>
      ))}
    </fieldset>
  )
}

type Dialog =
  | { kind: "add" }
  | { kind: "role"; user: User }
  | { kind: "password"; user: User }
  | { kind: "disable"; user: User }
  | { kind: "delete"; user: User }

function PasswordFields({
  name,
  password,
  repeat,
  setPassword,
  setRepeat,
}: {
  name: string
  password: string
  repeat: string
  setPassword: (v: string) => void
  setRepeat: (v: string) => void
}) {
  const { t } = useTranslation()
  return (
    <>
      <FormField label={t("users.password")} htmlFor="user-password" error={passwordProblem(name, password, repeat)}>
        <Input id="user-password" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
      </FormField>
      <FormField label={t("users.repeatPassword")} htmlFor="user-repeat">
        <Input id="user-repeat" type="password" autoComplete="new-password" value={repeat} onChange={(e) => setRepeat(e.target.value)} />
      </FormField>
    </>
  )
}

function AddUserDialog({ onClose, run }: { onClose: () => void; run: Runner }) {
  const { t } = useTranslation()
  const [name, setName] = React.useState("")
  const [role, setRole] = React.useState<Role>("observer")
  const [password, setPassword] = React.useState("")
  const [repeat, setRepeat] = React.useState("")
  const [error, setError] = React.useState<string>()
  const [busy, setBusy] = React.useState(false)
  const ok = !!name.trim() && !!password && password === repeat && !passwordProblem(name.trim(), password, repeat)
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && onClose()}
      title={t("users.add")}
      icon={UserPlusIcon}
      submitLabel={t("users.add")}
      busy={busy}
      error={error}
      canSubmit={ok}
      onSubmit={() => {
        setBusy(true)
        run({ kind: "create", name: name.trim(), role, password }, t("users.added", { name: name.trim().toLowerCase() }), {
          onDone: onClose,
          onError: (e) => {
            setBusy(false)
            setError(e)
          },
        })
      }}
    >
      <FormField label={t("users.userName")} htmlFor="user-name">
        <Input id="user-name" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </FormField>
      <FormField label={t("users.role")}>
        <RolePicker value={role} onChange={setRole} />
      </FormField>
      <PasswordFields name={name.trim()} password={password} repeat={repeat} setPassword={setPassword} setRepeat={setRepeat} />
    </FormDialog>
  )
}

function RoleDialog({ user, onClose, run }: { user: User; onClose: () => void; run: Runner }) {
  const { t } = useTranslation()
  const [role, setRole] = React.useState<Role>(user.role)
  const [error, setError] = React.useState<string>()
  const [busy, setBusy] = React.useState(false)
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && onClose()}
      title={t("users.changeRoleOf", { name: user.name })}
      icon={UserCogIcon}
      submitLabel={t("users.changeRole")}
      busy={busy}
      error={error}
      canSubmit={role !== user.role}
      onSubmit={() => {
        setBusy(true)
        run({ kind: "role", name: user.name, role }, t("users.roleChanged", { name: user.name }), {
          onDone: onClose,
          onError: (e) => {
            setBusy(false)
            setError(e)
          },
        })
      }}
    >
      <RolePicker value={role} onChange={setRole} />
    </FormDialog>
  )
}

function ResetPasswordDialog({ user, onClose, run }: { user: User; onClose: () => void; run: Runner }) {
  const { t } = useTranslation()
  const [password, setPassword] = React.useState("")
  const [repeat, setRepeat] = React.useState("")
  const [error, setError] = React.useState<string>()
  const [busy, setBusy] = React.useState(false)
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && onClose()}
      title={t("users.resetPasswordOf", { name: user.name })}
      icon={KeyRoundIcon}
      submitLabel={t("users.resetPassword")}
      busy={busy}
      error={error}
      canSubmit={!!password && password === repeat && !passwordProblem(user.name, password, repeat)}
      onSubmit={() => {
        setBusy(true)
        run({ kind: "password", name: user.name, password }, t("users.passwordReset", { name: user.name }), {
          onDone: onClose,
          onError: (e) => {
            setBusy(false)
            setError(e)
          },
        })
      }}
    >
      <PasswordFields name={user.name} password={password} repeat={repeat} setPassword={setPassword} setRepeat={setRepeat} />
    </FormDialog>
  )
}

type Runner = (
  a: UserAction,
  success: string,
  cb?: { onDone?: () => void; onError?: (message: string) => void }
) => void

export function UsersPage() {
  const { t } = useTranslation()
  const q = useUsers()
  const { me } = useMe()
  const action = useUserAction()
  const toast = useToast()
  const [dialog, setDialog] = React.useState<Dialog | null>(null)
  // The confirmation keeps its title while it fades out.
  const [target, setTarget] = React.useState<User>()
  const close = () => setDialog(null)
  const openDialog = (d: Dialog) => {
    setDialog(d)
    if ("user" in d) setTarget(d.user)
  }

  const run: Runner = (a, success, cb) =>
    action.mutate(a, {
      onSuccess: () => {
        toast("success", success)
        cb?.onDone?.()
      },
      onError: (e) => {
        if (cb?.onError) cb.onError(errorText(e))
        else toast("error", errorText(e))
      },
    })

  const items = q.data?.items ?? []

  return (
    <Page>
      <PageHeader
        crumbs={[{ label: t("nav.overview"), to: "/" }, { label: t("nav.users") }]}
        title={t("users.title")}
        actions={
          <>
            <RefreshButton keys={[["users"]]} />
            <Button size="sm" onClick={() => openDialog({ kind: "add" })}>
              <UserPlusIcon /> {t("users.add")}
            </Button>
          </>
        }
      />
      {q.isPending ? (
        <LoadingRows rows={4} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !items.length ? (
        <EmptyState title={t("users.empty")} icon={UsersIcon} />
      ) : (
        <Table>
          <TableHeader>
            <tr>
              <TableHead>{t("users.col.name")}</TableHead>
              <TableHead className="w-40">{t("users.col.role")}</TableHead>
              <TableHead className="w-32">{t("users.col.state")}</TableHead>
              <TableHead className="w-44">{t("users.col.lastLogin")}</TableHead>
              <TableHead className="w-44">{t("users.col.created")}</TableHead>
              <TableHead className="w-44 text-right">{t("users.col.actions")}</TableHead>
            </tr>
          </TableHeader>
          <TableBody>
            {items.map((u) => {
              const self = u.name === me?.name
              return (
                <TableRow key={u.name}>
                  <TableCell className="font-mono font-semibold">
                    <span className="inline-flex items-center gap-2">
                      {u.name}
                      {self && <Chip tone="green">{t("users.you")}</Chip>}
                    </span>
                  </TableCell>
                  <TableCell>
                    <RoleChip role={u.role} />
                  </TableCell>
                  <TableCell>
                    {u.disabled ? (
                      <StatusDot tone="gray">{t("users.disabled")}</StatusDot>
                    ) : (
                      <StatusDot tone="green">{t("users.enabled")}</StatusDot>
                    )}
                  </TableCell>
                  <TableCell title={fmtDateTime(u.last_login_at)}>
                    {u.last_login_at ? fmtRelative(u.last_login_at) : <span className="text-muted-foreground">{t("common.never")}</span>}
                  </TableCell>
                  <TableCell className="font-mono text-xs text-label">{fmtDateTime(u.created_at)}</TableCell>
                  <TableCell>
                    <div className="flex items-center justify-end gap-1">
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        title={t("users.changeRole")}
                        aria-label={t("users.changeRoleOf", { name: u.name })}
                        onClick={() => openDialog({ kind: "role", user: u })}
                      >
                        <UserCogIcon />
                      </Button>
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        title={t("users.resetPassword")}
                        aria-label={t("users.resetPasswordOf", { name: u.name })}
                        onClick={() => openDialog({ kind: "password", user: u })}
                      >
                        <KeyRoundIcon />
                      </Button>
                      {u.disabled ? (
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          title={t("users.enable")}
                          aria-label={t("users.enableUser", { name: u.name })}
                          disabled={action.isPending}
                          onClick={() =>
                            run({ kind: "disabled", name: u.name, disabled: false }, t("users.enabledToast", { name: u.name }))
                          }
                        >
                          <UserCheckIcon />
                        </Button>
                      ) : (
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          title={t("users.disable")}
                          aria-label={t("users.disableUser", { name: u.name })}
                          disabled={self}
                          onClick={() => openDialog({ kind: "disable", user: u })}
                        >
                          <UserXIcon />
                        </Button>
                      )}
                      <Button
                        variant="ghost"
                        size="icon-sm"
                        title={t("common.delete")}
                        aria-label={t("users.deleteUser", { name: u.name })}
                        disabled={self}
                        onClick={() => openDialog({ kind: "delete", user: u })}
                      >
                        <Trash2Icon />
                      </Button>
                    </div>
                  </TableCell>
                </TableRow>
              )
            })}
          </TableBody>
        </Table>
      )}

      {dialog?.kind === "add" && <AddUserDialog onClose={close} run={run} />}
      {dialog?.kind === "role" && <RoleDialog user={dialog.user} onClose={close} run={run} />}
      {dialog?.kind === "password" && <ResetPasswordDialog user={dialog.user} onClose={close} run={run} />}
      <Confirm
        open={dialog?.kind === "disable"}
        onOpenChange={(o) => !o && close()}
        title={t("users.disableTitle", { name: target?.name ?? "" })}
        confirmLabel={t("users.disable")}
        destructive
        onConfirm={() =>
          dialog?.kind === "disable" &&
          run({ kind: "disabled", name: dialog.user.name, disabled: true }, t("users.disabledToast", { name: dialog.user.name }))
        }
      >
        {t("users.disableText")}
      </Confirm>
      <Confirm
        open={dialog?.kind === "delete"}
        onOpenChange={(o) => !o && close()}
        title={t("users.deleteTitle", { name: target?.name ?? "" })}
        confirmLabel={t("common.delete")}
        destructive
        onConfirm={() =>
          dialog?.kind === "delete" && run({ kind: "delete", name: dialog.user.name }, t("users.deletedToast", { name: dialog.user.name }))
        }
      >
        {t("users.deleteText")}
      </Confirm>

    </Page>
  )
}
