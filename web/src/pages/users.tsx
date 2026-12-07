import * as React from "react"
import { KeyRoundIcon, Trash2Icon, UserCheckIcon, UserCogIcon, UserPlusIcon, UsersIcon, UserXIcon } from "lucide-react"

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
import { errorText, passwordProblem, ROLE_LABEL } from "@/lib/auth"
import { fmtDateTime, fmtRelative } from "@/lib/format"
import type { Tone } from "@/lib/tones"
import { cn } from "@/lib/utils"

const ROLE_TONE: Record<Role, Tone> = { admin: "purple", operator: "blue", observer: "gray" }

function RoleChip({ role }: { role: Role }) {
  return <Chip tone={ROLE_TONE[role]}>{ROLE_LABEL[role]}</Chip>
}

/** The three roles as a segmented control. */
function RolePicker({ value, onChange }: { value: Role; onChange: (r: Role) => void }) {
  return (
    <fieldset className="inline-flex items-center gap-1 self-start rounded-md bg-segment p-1">
      <legend className="sr-only">Role</legend>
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
          {ROLE_LABEL[r]}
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
  return (
    <>
      <FormField label="Password" htmlFor="user-password" error={passwordProblem(name, password, repeat)}>
        <Input id="user-password" type="password" autoComplete="new-password" value={password} onChange={(e) => setPassword(e.target.value)} />
      </FormField>
      <FormField label="Repeat password" htmlFor="user-repeat">
        <Input id="user-repeat" type="password" autoComplete="new-password" value={repeat} onChange={(e) => setRepeat(e.target.value)} />
      </FormField>
    </>
  )
}

function AddUserDialog({ onClose, run }: { onClose: () => void; run: Runner }) {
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
      title="Add user"
      icon={UserPlusIcon}
      submitLabel="Add user"
      busy={busy}
      error={error}
      canSubmit={ok}
      onSubmit={() => {
        setBusy(true)
        run({ kind: "create", name: name.trim(), role, password }, `User ${name.trim().toLowerCase()} added.`, {
          onDone: onClose,
          onError: (e) => {
            setBusy(false)
            setError(e)
          },
        })
      }}
    >
      <FormField label="User name" htmlFor="user-name">
        <Input id="user-name" autoComplete="off" value={name} onChange={(e) => setName(e.target.value)} />
      </FormField>
      <FormField label="Role">
        <RolePicker value={role} onChange={setRole} />
      </FormField>
      <PasswordFields name={name.trim()} password={password} repeat={repeat} setPassword={setPassword} setRepeat={setRepeat} />
    </FormDialog>
  )
}

function RoleDialog({ user, onClose, run }: { user: User; onClose: () => void; run: Runner }) {
  const [role, setRole] = React.useState<Role>(user.role)
  const [error, setError] = React.useState<string>()
  const [busy, setBusy] = React.useState(false)
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && onClose()}
      title={`Change role of ${user.name}`}
      icon={UserCogIcon}
      submitLabel="Change role"
      busy={busy}
      error={error}
      canSubmit={role !== user.role}
      onSubmit={() => {
        setBusy(true)
        run({ kind: "role", name: user.name, role }, `Role of ${user.name} changed.`, {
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
  const [password, setPassword] = React.useState("")
  const [repeat, setRepeat] = React.useState("")
  const [error, setError] = React.useState<string>()
  const [busy, setBusy] = React.useState(false)
  return (
    <FormDialog
      open
      onOpenChange={(o) => !o && onClose()}
      title={`Reset password of ${user.name}`}
      icon={KeyRoundIcon}
      submitLabel="Reset password"
      busy={busy}
      error={error}
      canSubmit={!!password && password === repeat && !passwordProblem(user.name, password, repeat)}
      onSubmit={() => {
        setBusy(true)
        run({ kind: "password", name: user.name, password }, `Password of ${user.name} reset.`, {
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
        crumbs={[{ label: "Overview", to: "/" }, { label: "Users" }]}
        title="Users"
        actions={
          <>
            <RefreshButton keys={[["users"]]} />
            <Button size="sm" onClick={() => openDialog({ kind: "add" })}>
              <UserPlusIcon /> Add user
            </Button>
          </>
        }
      />
      {q.isPending ? (
        <LoadingRows rows={4} />
      ) : q.isError ? (
        <ErrorState error={q.error} onRetry={() => void q.refetch()} />
      ) : !items.length ? (
        <EmptyState title="No users" icon={UsersIcon} />
      ) : (
        <Table>
          <TableHeader>
            <tr>
              <TableHead>Name</TableHead>
              <TableHead className="w-40">Role</TableHead>
              <TableHead className="w-32">State</TableHead>
              <TableHead className="w-44">Last login</TableHead>
              <TableHead className="w-44">Created</TableHead>
              <TableHead className="w-44 text-right">Actions</TableHead>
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
                      {self && <Chip tone="green">you</Chip>}
                    </span>
                  </TableCell>
                  <TableCell>
                    <RoleChip role={u.role} />
                  </TableCell>
                  <TableCell>
                    {u.disabled ? <StatusDot tone="gray">Disabled</StatusDot> : <StatusDot tone="green">Enabled</StatusDot>}
                  </TableCell>
                  <TableCell title={fmtDateTime(u.last_login_at)}>
                    {u.last_login_at ? fmtRelative(u.last_login_at) : <span className="text-muted-foreground">never</span>}
                  </TableCell>
                  <TableCell className="font-mono text-xs text-label">{fmtDateTime(u.created_at)}</TableCell>
                  <TableCell>
                    <div className="flex items-center justify-end gap-1">
                      <Button variant="ghost" size="icon-sm" title="Change role" aria-label={`Change role of ${u.name}`} onClick={() => openDialog({ kind: "role", user: u })}>
                        <UserCogIcon />
                      </Button>
                      <Button variant="ghost" size="icon-sm" title="Reset password" aria-label={`Reset password of ${u.name}`} onClick={() => openDialog({ kind: "password", user: u })}>
                        <KeyRoundIcon />
                      </Button>
                      {u.disabled ? (
                        <Button
                          variant="ghost"
                          size="icon-sm"
                          title="Enable"
                          aria-label={`Enable ${u.name}`}
                          disabled={action.isPending}
                          onClick={() => run({ kind: "disabled", name: u.name, disabled: false }, `${u.name} enabled.`)}
                        >
                          <UserCheckIcon />
                        </Button>
                      ) : (
                        <Button variant="ghost" size="icon-sm" title="Disable" aria-label={`Disable ${u.name}`} disabled={self} onClick={() => openDialog({ kind: "disable", user: u })}>
                          <UserXIcon />
                        </Button>
                      )}
                      <Button variant="ghost" size="icon-sm" title="Delete" aria-label={`Delete ${u.name}`} disabled={self} onClick={() => openDialog({ kind: "delete", user: u })}>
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
        title={`Disable ${target?.name ?? ""}?`}
        confirmLabel="Disable"
        destructive
        onConfirm={() => dialog?.kind === "disable" && run({ kind: "disabled", name: dialog.user.name, disabled: true }, `${dialog.user.name} disabled.`)}
      >
        They are signed out and cannot sign in until enabled again.
      </Confirm>
      <Confirm
        open={dialog?.kind === "delete"}
        onOpenChange={(o) => !o && close()}
        title={`Delete ${target?.name ?? ""}?`}
        confirmLabel="Delete"
        destructive
        onConfirm={() => dialog?.kind === "delete" && run({ kind: "delete", name: dialog.user.name }, `${dialog.user.name} deleted.`)}
      >
        The account is removed. The audit log keeps its entries.
      </Confirm>
    </Page>
  )
}
