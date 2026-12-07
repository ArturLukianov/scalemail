import * as React from "react"
import { createBrowserRouter, Link, RouterProvider } from "react-router"

import { CompassIcon } from "lucide-react"
import { useTranslation } from "react-i18next"

import { setUnauthorizedHandler } from "@/api/client"
import { Layout } from "@/components/layout"
import { Page, PageHeader } from "@/components/page"
import { EmptyState, LoadingRows } from "@/components/states"
import { buttonVariants } from "@/components/ui/button"

function NotFound() {
  const { t } = useTranslation()
  return (
    <Page>
      <PageHeader crumbs={[{ label: t("nav.overview"), to: "/" }, { label: t("nav.notFound") }]} title={t("nav.notFound")} />
      <EmptyState
        title={t("nav.noSuchPage")}
        icon={CompassIcon}
        action={
          <Link to="/" className={buttonVariants({ variant: "outline", size: "sm" })}>
            {t("nav.backToOverview")}
          </Link>
        }
      >
        {t("nav.noSuchPageText")}
      </EmptyState>
    </Page>
  )
}

// Pages are loaded on demand; the charts library is only needed on the
// overview.
const router = createBrowserRouter([
  { path: "/login", lazy: async () => ({ Component: (await import("@/pages/login")).LoginPage }) },
  {
    element: <Layout />,
    HydrateFallback: () => (
      <Page>
        <LoadingRows />
      </Page>
    ),
    children: [
      { index: true, lazy: async () => ({ Component: (await import("@/pages/overview")).OverviewPage }) },
      { path: "messages", lazy: async () => ({ Component: (await import("@/pages/messages")).MessagesPage }) },
      { path: "messages/:id", lazy: async () => ({ Component: (await import("@/pages/message")).MessagePage }) },
      { path: "quarantine", lazy: async () => ({ Component: (await import("@/pages/quarantine")).QuarantinePage }) },
      { path: "campaigns", lazy: async () => ({ Component: (await import("@/pages/campaigns")).CampaignsPage }) },
      { path: "rules", lazy: async () => ({ Component: (await import("@/pages/rules")).RulesPage }) },
      { path: "plugins", lazy: async () => ({ Component: (await import("@/pages/plugins")).PluginsPage }) },
      { path: "feeds", lazy: async () => ({ Component: (await import("@/pages/feeds")).FeedsPage }) },
      { path: "policy/context", lazy: async () => ({ Component: (await import("@/pages/context")).ContextPage }) },
      { path: "policy/posture", lazy: async () => ({ Component: (await import("@/pages/posture")).PosturePage }) },
      { path: "policy/blocklist", lazy: async () => ({ Component: (await import("@/pages/blocklist")).BlocklistPage }) },
      { path: "policy", lazy: async () => ({ Component: (await import("@/pages/policy")).PolicyPage }) },
      { path: "admin/users", lazy: async () => ({ Component: (await import("@/pages/users")).UsersPage }) },
      { path: "admin/audit", lazy: async () => ({ Component: (await import("@/pages/audit")).AuditPage }) },
      { path: "*", Component: NotFound },
    ],
  },
])

export default function App() {
  React.useEffect(() => {
    // A 401 on any request means the session is gone: sign in again, then
    // come back. Signing in clears what was loaded.
    setUnauthorizedHandler(() => {
      const { pathname, search } = router.state.location
      if (pathname === "/login") return
      void router.navigate(`/login?next=${encodeURIComponent(pathname + search)}`, { replace: true })
    })
    return () => setUnauthorizedHandler(undefined)
  }, [])
  return <RouterProvider router={router} />
}
