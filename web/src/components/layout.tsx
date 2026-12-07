import * as React from "react"
import { NavLink, Outlet, useLocation } from "react-router"
import {
  ArchiveIcon,
  BlocksIcon,
  Building2Icon,
  ChevronRightIcon,
  ChevronsLeftIcon,
  InboxIcon,
  LayoutDashboardIcon,
  ListChecksIcon,
  MailIcon,
  MegaphoneIcon,
  MonitorIcon,
  MoonIcon,
  RadarIcon,
  RssIcon,
  ScaleIcon,
  ScrollTextIcon,
  ShieldBanIcon,
  ShieldCheckIcon,
  ShieldIcon,
  SlidersHorizontalIcon,
  SunIcon,
  UsersIcon,
} from "lucide-react"

import { useTranslation } from "react-i18next"

import { useMe } from "@/api/auth"
import { ApiError } from "@/api/client"
import { useOverview, usePolicy, useProblems } from "@/api/hooks"
import { MonitorBadge } from "@/components/badges"
import { useTheme, type Theme } from "@/components/theme"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { cn } from "@/lib/utils"

// Loaded on demand: its menu and dialog are not needed to show a page.
const UserMenu = React.lazy(async () => ({ default: (await import("@/components/user-menu")).UserMenu }))
// Without sign-in there is no user menu; the language choice stands alone.
const LanguageMenu = React.lazy(async () => ({ default: (await import("@/components/user-menu")).LanguageMenu }))

type Icon = React.ComponentType<{ className?: string }>

interface Item {
  to: string
  label: string
  icon: Icon
  end?: boolean
  badge?: number
  /** What the badge counts, for the collapsed sidebar's tooltip. */
  badgeLabel?: string
}

interface Section {
  id: string
  label: string
  icon: Icon
  items: Item[]
  dot?: boolean
}

type Entry = Item | Section

const isSection = (e: Entry): e is Section => "items" in e

const TITLES = [
  [/^\/$/, "overview"],
  [/^\/messages\/.+/, "message"],
  [/^\/messages/, "messages"],
  [/^\/quarantine/, "quarantine"],
  [/^\/campaigns/, "campaigns"],
  [/^\/rules/, "rules"],
  [/^\/plugins/, "plugins"],
  [/^\/feeds/, "feeds"],
  [/^\/policy\/context/, "companyContext"],
  [/^\/policy\/blocklist/, "blocklist"],
  [/^\/policy\/posture/, "posture"],
  [/^\/admin\/users/, "users"],
  [/^\/admin\/audit/, "audit"],
  [/^\/policy/, "verdicts"],
] as const

const SIDEBAR_KEY = "scalemail-sidebar"

function useSidebarState(): [boolean, (v: boolean) => void] {
  const [expanded, setExpanded] = React.useState(() => {
    try {
      const v = localStorage.getItem(SIDEBAR_KEY)
      if (v === "collapsed") return false
      if (v === "expanded") return true
    } catch {
      // storage disabled
    }
    return typeof window.matchMedia !== "function" || !window.matchMedia("(max-width: 1100px)").matches
  })
  const set = React.useCallback((v: boolean) => {
    setExpanded(v)
    try {
      localStorage.setItem(SIDEBAR_KEY, v ? "expanded" : "collapsed")
    } catch {
      // storage disabled
    }
  }, [])
  return [expanded, set]
}

function isActive(pathname: string, it: Item) {
  return it.end ? pathname === it.to : pathname === it.to || pathname.startsWith(`${it.to}/`)
}

/** An icon-only control of the collapsed sidebar, with its label in a tooltip. */
function IconTip({ label, children }: { label: React.ReactNode; children: React.ReactElement }) {
  return (
    <Tooltip>
      <TooltipTrigger render={children} />
      <TooltipContent side="right" sideOffset={10}>
        {label}
      </TooltipContent>
    </Tooltip>
  )
}

const navBase =
  "flex h-9 w-full items-center gap-2.5 rounded-lg border border-transparent px-2 text-sm font-medium text-foreground/90 transition-colors outline-none hover:bg-nav-hover focus-visible:ring-2 focus-visible:ring-ring [&_svg]:size-5 [&_svg]:shrink-0"

function Badge({ n }: { n: number }) {
  return (
    <span className="ml-auto rounded-full bg-tone-red-bg px-2 py-0.5 text-xs font-semibold text-tone-red tabular-nums">
      {n > 999 ? "999+" : n}
    </span>
  )
}

function ExpandedSection({ s, pathname }: { s: Section; pathname: string }) {
  const containsActive = s.items.some((it) => isActive(pathname, it))
  const [open, setOpen] = React.useState(true)
  return (
    <div>
      <button
        type="button"
        aria-expanded={open}
        onClick={() => setOpen(!open)}
        className={cn(navBase, containsActive && !open && "border-nav-border")}
      >
        <span className="relative">
          <s.icon />
          {s.dot && <span className="absolute -top-0.5 -right-0.5 size-2 rounded-full bg-tone-red" />}
        </span>
        <span className="min-w-0 flex-1 truncate text-left">{s.label}</span>
        <ChevronRightIcon className={cn("text-muted-foreground transition-transform", open && "rotate-90")} />
      </button>
      {open && (
        <div className="mt-1 flex flex-col gap-1">
          {s.items.map((it) => (
            <NavLink
              key={it.to}
              to={it.to}
              end={it.end}
              className={cn(
                navBase,
                "pl-[2.375rem] font-normal",
                isActive(pathname, it) && "bg-nav-active font-medium text-foreground"
              )}
            >
              <span className="min-w-0 truncate" title={it.label}>
                {it.label}
              </span>
              {it.badge ? <Badge n={it.badge} /> : null}
            </NavLink>
          ))}
        </div>
      )}
    </div>
  )
}

const THEME_NEXT: Record<Theme, Theme> = { light: "dark", dark: "system", system: "light" }
const THEME_ICON: Record<Theme, Icon> = { light: SunIcon, dark: MoonIcon, system: MonitorIcon }

function Sidebar({ expanded, setExpanded }: { expanded: boolean; setExpanded: (v: boolean) => void }) {
  const { t } = useTranslation()
  const { pathname } = useLocation()
  const overview = useOverview("24h")
  const held = overview.data?.quarantine_held ?? 0
  const problems = useProblems()
  const pluginProblems = problems.data?.plugins.length ?? 0
  const feedProblems = problems.data?.feeds.length ?? 0
  const postureProblems = problems.data?.posture?.length ?? 0
  const { theme, setTheme } = useTheme()
  const ThemeIcon = THEME_ICON[theme]
  const { me, can } = useMe()
  const local = me?.auth_mode === "local"
  const monitor = usePolicy().data?.mode === "monitor"

  const admin: Item[] = [
    ...(local && can("admin") ? [{ to: "/admin/users", label: t("nav.users"), icon: UsersIcon }] : []),
    ...(can("audit") ? [{ to: "/admin/audit", label: t("nav.audit"), icon: ScrollTextIcon }] : []),
  ]

  const nav: Entry[][] = [
    [
      { to: "/", label: t("nav.overview"), icon: LayoutDashboardIcon, end: true },
      {
        id: "mail",
        label: t("nav.mail"),
        icon: MailIcon,
        dot: held > 0,
        items: [
          { to: "/messages", label: t("nav.messages"), icon: InboxIcon },
          {
            to: "/quarantine",
            label: t("nav.quarantine"),
            icon: ArchiveIcon,
            badge: held,
            badgeLabel: t("nav.held", { count: held }),
          },
          { to: "/campaigns", label: t("nav.campaigns"), icon: MegaphoneIcon },
        ],
      },
      {
        id: "detection",
        label: t("nav.detection"),
        icon: RadarIcon,
        dot: pluginProblems + feedProblems > 0,
        items: [
          { to: "/rules", label: t("nav.rules"), icon: ListChecksIcon },
          {
            to: "/plugins",
            label: t("nav.plugins"),
            icon: BlocksIcon,
            badge: pluginProblems,
            badgeLabel: t("nav.pluginProblems", { count: pluginProblems }),
          },
          {
            to: "/feeds",
            label: t("nav.feeds"),
            icon: RssIcon,
            badge: feedProblems,
            badgeLabel: t("nav.feedProblems", { count: feedProblems }),
          },
        ],
      },
    ],
    [
      {
        id: "policy",
        label: t("nav.policy"),
        icon: SlidersHorizontalIcon,
        dot: postureProblems > 0,
        items: [
          { to: "/policy", label: t("nav.verdicts"), icon: ScaleIcon, end: true },
          { to: "/policy/context", label: t("nav.companyContext"), icon: Building2Icon },
          { to: "/policy/blocklist", label: t("nav.blocklist"), icon: ShieldBanIcon },
          {
            to: "/policy/posture",
            label: t("nav.posture"),
            icon: ShieldCheckIcon,
            badge: postureProblems,
            badgeLabel: t("nav.postureProblems", { count: postureProblems }),
          },
        ],
      },
      ...(admin.length ? [{ id: "admin", label: t("nav.administration"), icon: ShieldIcon, items: admin }] : []),
    ],
  ]

  const status = overview.isError
    ? { cls: "bg-tone-red", label: t("nav.apiUnreachable") }
    : overview.isPending
      ? { cls: "bg-tone-purple", label: t("nav.connecting") }
      : { cls: "bg-tone-green", label: t("nav.online") }
  const themeLabel = t("nav.theme", { theme: t(`nav.themes.${theme}`) })

  const statusDot = <span className={cn("size-2.5 shrink-0 rounded-full ring-3 ring-current/20", status.cls)} />

  return (
    <aside
      className={cn(
        "fixed inset-y-0 left-0 z-30 flex flex-col border-r bg-background transition-[width] duration-200",
        expanded ? "w-60" : "w-14"
      )}
      aria-label={t("nav.main")}
    >
      <div className={cn("flex h-14 shrink-0 items-center border-b", expanded ? "px-4" : "justify-center")}>
        {expanded ? (
          <>
            <NavLink to="/" className="flex items-center gap-2.5 rounded outline-none focus-visible:ring-2 focus-visible:ring-ring">
              <Logo className="size-6" />
              <span className="text-lg font-semibold tracking-tight text-[#15803d] dark:text-[#4ade80]">Scalemail</span>
            </NavLink>
            {monitor && <MonitorBadge className="ml-2 h-5 px-1.5" />}
            <button
              type="button"
              onClick={() => setExpanded(false)}
              className="ml-auto rounded p-1 text-muted-foreground hover:text-brand focus-visible:ring-2 focus-visible:ring-ring"
              aria-label={t("nav.collapse")}
              title={t("nav.collapse")}
            >
              <ChevronsLeftIcon className="size-5" />
            </button>
          </>
        ) : (
          <IconTip label={t("nav.expand")}>
            <button
              type="button"
              onClick={() => setExpanded(true)}
              className="rounded p-1 text-muted-foreground hover:text-brand focus-visible:ring-2 focus-visible:ring-ring"
              aria-label={t("nav.expand")}
            >
              <ChevronsLeftIcon className="size-5 rotate-180" />
            </button>
          </IconTip>
        )}
      </div>

      <nav className={cn("flex flex-1 flex-col gap-2 overflow-y-auto", expanded ? "p-2" : "items-center px-2 py-2")}>
        {nav.map((group, gi) => (
          <React.Fragment key={gi}>
            {gi > 0 && <div className="my-1 w-full border-t" />}
            {group.map((e) =>
              expanded ? (
                isSection(e) ? (
                  <ExpandedSection key={e.id} s={e} pathname={pathname} />
                ) : (
                  <NavLink
                    key={e.to}
                    to={e.to}
                    end={e.end}
                    className={cn(navBase, isActive(pathname, e) && "border-nav-border")}
                  >
                    <e.icon />
                    <span className="min-w-0 truncate">{e.label}</span>
                  </NavLink>
                )
              ) : (
                (isSection(e) ? e.items : [e]).map((it) => (
                  <IconTip key={it.to} label={it.badge ? `${it.label} · ${it.badgeLabel ?? it.badge}` : it.label}>
                    <NavLink
                      to={it.to}
                      end={it.end}
                      aria-label={it.label}
                      className={cn(
                        navBase,
                        "relative size-10 justify-center px-0",
                        isActive(pathname, it) && "border-nav-border bg-nav-active"
                      )}
                    >
                      <it.icon />
                      {it.badge ? <span className="absolute top-1.5 right-1.5 size-2 rounded-full bg-tone-red" /> : null}
                    </NavLink>
                  </IconTip>
                ))
              )
            )}
          </React.Fragment>
        ))}
      </nav>

      <div className={cn("flex flex-col gap-1 border-t", expanded ? "p-2" : "items-center p-2")}>
        {expanded ? (
          <>
            <output className={cn(navBase, "pointer-events-none")}>
              <span className="flex size-5 items-center justify-center">{statusDot}</span>
              <span className="truncate">{status.label}</span>
            </output>
            <button type="button" className={navBase} onClick={() => setTheme(THEME_NEXT[theme])} aria-label={themeLabel}>
              <ThemeIcon />
              <span className="min-w-0 truncate">{themeLabel}</span>
            </button>
            {!local && (
              <React.Suspense fallback={null}>
                <LanguageMenu expanded itemClass={navBase} />
              </React.Suspense>
            )}
          </>
        ) : (
          <>
            <IconTip label={status.label}>
              <output className={cn(navBase, "size-10 justify-center px-0")} aria-label={status.label}>
                {statusDot}
              </output>
            </IconTip>
            <IconTip
              label={t("nav.themeNext", { theme: t(`nav.themes.${theme}`), next: t(`nav.themes.${THEME_NEXT[theme]}`) })}
            >
              <button
                type="button"
                className={cn(navBase, "size-10 justify-center px-0")}
                onClick={() => setTheme(THEME_NEXT[theme])}
                aria-label={themeLabel}
              >
                <ThemeIcon />
              </button>
            </IconTip>
            {!local && (
              <React.Suspense fallback={null}>
                <LanguageMenu expanded={false} itemClass={navBase} />
              </React.Suspense>
            )}
          </>
        )}
        {local && me && (
          <React.Suspense fallback={null}>
            <UserMenu me={me} expanded={expanded} itemClass={navBase} />
          </React.Suspense>
        )}
      </div>
    </aside>
  )
}

/** Six armour scales in the shape of an envelope flap. */
export function Logo({ className }: { className?: string }) {
  const scale = (x: number, y: number, w = 7.2) => `M${x} ${y}h${w}v5a${w / 2} ${w / 2} 0 0 1 -${w} 0z`
  const row = (y: number, xs: number[], w?: number) => xs.map((x) => scale(w ? x : x + 0.4, y, w)).join("")
  const id = React.useId()
  const cut = { fill: "#000", stroke: "#000", strokeWidth: 1.6, strokeLinejoin: "round" as const }
  return (
    <svg viewBox="0 0 32 32" className={className} aria-hidden="true">
      <defs>
        <mask id={`${id}a`}>
          <rect width="32" height="32" fill="#fff" />
          <path d={row(6.5, [4, 12, 20], 8)} {...cut} />
        </mask>
        <mask id={`${id}b`}>
          <rect width="32" height="32" fill="#fff" />
          <path d={row(13, [8, 16], 8)} {...cut} />
        </mask>
      </defs>
      <path d={row(6.5, [4, 12, 20])} fill="#4ade80" />
      <path d={row(13, [8, 16])} fill="#22a34a" mask={`url(#${id}a)`} />
      <path d={row(19.5, [12])} fill="#15803d" mask={`url(#${id}b)`} />
    </svg>
  )
}

export function Layout() {
  const { t } = useTranslation()
  const { pathname } = useLocation()
  const key = TITLES.find(([re]) => re.test(pathname))?.[1]
  const title = key ? t(`nav.${key}`) : "Scalemail"
  const [expanded, setExpanded] = useSidebarState()

  React.useEffect(() => {
    document.title = `${title} · Scalemail`
  }, [title])

  React.useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "b") {
        e.preventDefault()
        setExpanded(!expanded)
      }
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [expanded, setExpanded])

  // Nothing is shown before the server says who is signed in; a 401 sends
  // the browser to the login page (App sets that up).
  const { query: meQuery } = useMe()
  if (meQuery.isPending || (meQuery.error instanceof ApiError && meQuery.error.status === 401)) return null

  return (
    <TooltipProvider>
      <Sidebar expanded={expanded} setExpanded={setExpanded} />
      <main className={cn("min-h-svh min-w-0 transition-[padding] duration-200", expanded ? "pl-60" : "pl-14")}>
        <Outlet />
      </main>
    </TooltipProvider>
  )
}
