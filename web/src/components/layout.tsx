import * as React from "react"
import { NavLink, Outlet, useLocation } from "react-router"
import {
  ArchiveIcon,
  BlocksIcon,
  Building2Icon,
  ChevronRightIcon,
  ChevronsLeftIcon,
  InboxIcon,
  KeyboardIcon,
  LayoutDashboardIcon,
  ListChecksIcon,
  MailIcon,
  MonitorIcon,
  MoonIcon,
  RadarIcon,
  RssIcon,
  ScaleIcon,
  ShieldHalfIcon,
  SlidersHorizontalIcon,
  SunIcon,
} from "lucide-react"

import { useOverview } from "@/api/hooks"
import { useTheme, type Theme } from "@/components/theme"
import { Tooltip, TooltipContent, TooltipProvider, TooltipTrigger } from "@/components/ui/tooltip"
import { cn } from "@/lib/utils"

type Icon = React.ComponentType<{ className?: string }>

interface Item {
  to: string
  label: string
  icon: Icon
  end?: boolean
  badge?: number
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

const TITLES: [RegExp, string][] = [
  [/^\/$/, "Overview"],
  [/^\/messages\/.+/, "Message"],
  [/^\/messages/, "Messages"],
  [/^\/quarantine/, "Quarantine"],
  [/^\/rules/, "Rules"],
  [/^\/plugins/, "Plugins"],
  [/^\/feeds/, "Feeds"],
  [/^\/policy\/context/, "Company context"],
  [/^\/policy/, "Policy"],
]

const SIDEBAR_KEY = "mailgate-sidebar"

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
        <span className="flex-1 text-left">{s.label}</span>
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
              {it.label}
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
  const { pathname } = useLocation()
  const overview = useOverview("24h")
  const held = overview.data?.quarantine_held ?? 0
  const { theme, setTheme } = useTheme()
  const ThemeIcon = THEME_ICON[theme]

  const nav: Entry[][] = [
    [
      { to: "/", label: "Overview", icon: LayoutDashboardIcon, end: true },
      {
        id: "mail",
        label: "Mail",
        icon: MailIcon,
        dot: held > 0,
        items: [
          { to: "/messages", label: "Messages", icon: InboxIcon },
          { to: "/quarantine", label: "Quarantine", icon: ArchiveIcon, badge: held },
        ],
      },
      {
        id: "detection",
        label: "Detection",
        icon: RadarIcon,
        items: [
          { to: "/rules", label: "Rules", icon: ListChecksIcon },
          { to: "/plugins", label: "Plugins", icon: BlocksIcon },
          { to: "/feeds", label: "Feeds", icon: RssIcon },
        ],
      },
    ],
    [
      {
        id: "policy",
        label: "Policy",
        icon: SlidersHorizontalIcon,
        items: [
          { to: "/policy", label: "Verdicts & plugins", icon: ScaleIcon, end: true },
          { to: "/policy/context", label: "Company context", icon: Building2Icon },
        ],
      },
    ],
  ]

  const status = overview.isError
    ? { cls: "bg-tone-red", label: "API unreachable" }
    : overview.isPending
      ? { cls: "bg-tone-purple", label: "Connecting" }
      : { cls: "bg-tone-green", label: "Gateway online" }

  const statusDot = <span className={cn("size-2.5 shrink-0 rounded-full ring-3 ring-current/20", status.cls)} />

  return (
    <aside
      className={cn(
        "fixed inset-y-0 left-0 z-30 flex flex-col border-r bg-background transition-[width] duration-200",
        expanded ? "w-60" : "w-14"
      )}
      aria-label="Main navigation"
    >
      <div className={cn("flex h-14 shrink-0 items-center border-b", expanded ? "px-4" : "justify-center")}>
        {expanded ? (
          <>
            <NavLink to="/" className="flex items-center gap-2.5 rounded outline-none focus-visible:ring-2 focus-visible:ring-ring">
              <ShieldHalfIcon className="size-5 text-brand" />
              <span className="text-lg font-semibold tracking-tight text-brand">Mailgate</span>
            </NavLink>
            <button
              type="button"
              onClick={() => setExpanded(false)}
              className="ml-auto rounded p-1 text-muted-foreground hover:text-brand focus-visible:ring-2 focus-visible:ring-ring"
              aria-label="Collapse sidebar"
              title="Collapse sidebar (Ctrl+B)"
            >
              <ChevronsLeftIcon className="size-5" />
            </button>
          </>
        ) : (
          <IconTip label="Expand sidebar (Ctrl+B)">
            <button
              type="button"
              onClick={() => setExpanded(true)}
              className="rounded p-1 text-muted-foreground hover:text-brand focus-visible:ring-2 focus-visible:ring-ring"
              aria-label="Expand sidebar"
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
                    {e.label}
                  </NavLink>
                )
              ) : (
                (isSection(e) ? e.items : [e]).map((it) => (
                  <IconTip key={it.to} label={it.badge ? `${it.label} · ${it.badge} held` : it.label}>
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
            <button type="button" className={navBase} onClick={() => setTheme(THEME_NEXT[theme])} aria-label={`Theme: ${theme}`}>
              <ThemeIcon />
              <span className="capitalize">Theme: {theme}</span>
            </button>
            <div className={cn(navBase, "pointer-events-none font-normal text-muted-foreground")}>
              <KeyboardIcon />
              <span className="text-xs">
                <kbd className="font-mono">j</kbd> <kbd className="font-mono">k</kbd> move · <kbd className="font-mono">↵</kbd> open
                · <kbd className="font-mono">Esc</kbd> close
              </span>
            </div>
          </>
        ) : (
          <>
            <IconTip label={status.label}>
              <output className={cn(navBase, "size-10 justify-center px-0")} aria-label={status.label}>
                {statusDot}
              </output>
            </IconTip>
            <IconTip label={`Theme: ${theme} (click for ${THEME_NEXT[theme]})`}>
              <button
                type="button"
                className={cn(navBase, "size-10 justify-center px-0")}
                onClick={() => setTheme(THEME_NEXT[theme])}
                aria-label={`Theme: ${theme}`}
              >
                <ThemeIcon />
              </button>
            </IconTip>
            <IconTip label="j/k move · Enter open · Esc close">
              <span className={cn(navBase, "size-10 justify-center px-0 text-muted-foreground")} aria-label="Keyboard shortcuts">
                <KeyboardIcon />
              </span>
            </IconTip>
          </>
        )}
      </div>
    </aside>
  )
}

export function Layout() {
  const { pathname } = useLocation()
  const title = TITLES.find(([re]) => re.test(pathname))?.[1] ?? "Mailgate"
  const [expanded, setExpanded] = useSidebarState()

  React.useEffect(() => {
    document.title = `${title} · Mailgate`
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

  return (
    <TooltipProvider>
      <Sidebar expanded={expanded} setExpanded={setExpanded} />
      <main className={cn("min-h-svh min-w-0 transition-[padding] duration-200", expanded ? "pl-60" : "pl-14")}>
        <Outlet />
      </main>
    </TooltipProvider>
  )
}
