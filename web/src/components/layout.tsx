import * as React from "react"
import { NavLink, Outlet, useLocation } from "react-router"
import {
  ActivityIcon,
  ArchiveIcon,
  BlocksIcon,
  GaugeIcon,
  ListChecksIcon,
  MailIcon,
  RssIcon,
  ShieldCheckIcon,
  ShieldIcon,
} from "lucide-react"

import { useOverview } from "@/api/hooks"
import { ThemeToggle } from "@/components/theme"
import { Separator } from "@/components/ui/separator"
import {
  Sidebar,
  SidebarContent,
  SidebarFooter,
  SidebarGroup,
  SidebarGroupContent,
  SidebarGroupLabel,
  SidebarHeader,
  SidebarInset,
  SidebarMenu,
  SidebarMenuBadge,
  SidebarMenuButton,
  SidebarMenuItem,
  SidebarProvider,
  SidebarRail,
  SidebarTrigger,
} from "@/components/ui/sidebar"
import { TooltipProvider } from "@/components/ui/tooltip"

interface NavItem {
  to: string
  label: string
  icon: React.ComponentType
  end?: boolean
}

const MAIL: NavItem[] = [
  { to: "/", label: "Overview", icon: GaugeIcon, end: true },
  { to: "/messages", label: "Messages", icon: MailIcon },
  { to: "/quarantine", label: "Quarantine", icon: ArchiveIcon },
]

const SYSTEM: NavItem[] = [
  { to: "/rules", label: "Rules", icon: ListChecksIcon },
  { to: "/plugins", label: "Plugins", icon: BlocksIcon },
  { to: "/feeds", label: "Feeds", icon: RssIcon },
  { to: "/policy", label: "Policy", icon: ShieldCheckIcon },
]

const TITLES: [RegExp, string][] = [
  [/^\/$/, "Overview"],
  [/^\/messages\/.+/, "Message"],
  [/^\/messages/, "Messages"],
  [/^\/quarantine/, "Quarantine"],
  [/^\/rules/, "Rules"],
  [/^\/plugins/, "Plugins"],
  [/^\/feeds/, "Feeds"],
  [/^\/policy/, "Policy"],
]

function NavGroup({ label, items, held }: { label: string; items: NavItem[]; held?: number }) {
  const { pathname } = useLocation()
  return (
    <SidebarGroup>
      <SidebarGroupLabel>{label}</SidebarGroupLabel>
      <SidebarGroupContent>
        <SidebarMenu>
          {items.map((it) => {
            const active = it.end ? pathname === it.to : pathname.startsWith(it.to)
            return (
              <SidebarMenuItem key={it.to}>
                <SidebarMenuButton
                  isActive={active}
                  tooltip={it.label}
                  render={<NavLink to={it.to} end={it.end} />}
                >
                  <it.icon />
                  <span>{it.label}</span>
                </SidebarMenuButton>
                {it.to === "/quarantine" && held ? <SidebarMenuBadge>{held}</SidebarMenuBadge> : null}
              </SidebarMenuItem>
            )
          })}
        </SidebarMenu>
      </SidebarGroupContent>
    </SidebarGroup>
  )
}

export function Layout() {
  const { pathname } = useLocation()
  const title = TITLES.find(([re]) => re.test(pathname))?.[1] ?? "Mailgate"
  const overview = useOverview("24h")

  React.useEffect(() => {
    document.title = `${title} · Mailgate`
  }, [title])

  return (
    <TooltipProvider>
      <SidebarProvider>
        <Sidebar collapsible="icon">
          <SidebarHeader>
            <SidebarMenu>
              <SidebarMenuItem>
                <SidebarMenuButton size="lg" render={<NavLink to="/" />}>
                  <div className="flex aspect-square size-8 items-center justify-center rounded-lg bg-sidebar-primary text-sidebar-primary-foreground">
                    <ShieldIcon className="size-4" />
                  </div>
                  <div className="grid flex-1 text-left text-sm leading-tight">
                    <span className="truncate font-semibold">Mailgate</span>
                    <span className="truncate text-xs text-muted-foreground">mail filtering gateway</span>
                  </div>
                </SidebarMenuButton>
              </SidebarMenuItem>
            </SidebarMenu>
          </SidebarHeader>
          <SidebarContent>
            <NavGroup label="Mail" items={MAIL} held={overview.data?.quarantine_held} />
            <NavGroup label="System" items={SYSTEM} />
          </SidebarContent>
          <SidebarFooter>
            <div className="flex items-center gap-2 px-2 text-xs text-muted-foreground group-data-[collapsible=icon]:hidden">
              <ActivityIcon className="size-3.5" />
              <span>
                <kbd className="font-mono">j</kbd>/<kbd className="font-mono">k</kbd> move ·{" "}
                <kbd className="font-mono">Enter</kbd> open · <kbd className="font-mono">Esc</kbd> back
              </span>
            </div>
          </SidebarFooter>
          <SidebarRail />
        </Sidebar>
        <SidebarInset className="min-w-0">
          <header className="sticky top-0 z-10 flex h-12 shrink-0 items-center gap-2 border-b bg-background/95 px-3 backdrop-blur">
            <SidebarTrigger />
            <Separator orientation="vertical" className="mx-1 h-4" />
            <h1 className="text-sm font-medium">{title}</h1>
            <div className="ml-auto flex items-center gap-1">
              <ThemeToggle />
            </div>
          </header>
          <div className="min-w-0 flex-1 p-4">
            <Outlet />
          </div>
        </SidebarInset>
      </SidebarProvider>
    </TooltipProvider>
  )
}
