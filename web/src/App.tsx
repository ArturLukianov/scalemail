import { createBrowserRouter, Link, RouterProvider } from "react-router"

import { CompassIcon } from "lucide-react"

import { Layout } from "@/components/layout"
import { Page, PageHeader } from "@/components/page"
import { EmptyState, LoadingRows } from "@/components/states"
import { buttonVariants } from "@/components/ui/button"

function NotFound() {
  return (
    <Page>
      <PageHeader crumbs={[{ label: "Overview", to: "/" }, { label: "Not found" }]} title="Not found" />
      <EmptyState
        title="No such page"
        icon={CompassIcon}
        action={
          <Link to="/" className={buttonVariants({ variant: "outline", size: "sm" })}>
            Back to the overview
          </Link>
        }
      >
        The address does not match any page of the console.
      </EmptyState>
    </Page>
  )
}

// Pages are loaded on demand; the charts library is only needed on the
// overview.
const router = createBrowserRouter([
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
      { path: "rules", lazy: async () => ({ Component: (await import("@/pages/rules")).RulesPage }) },
      { path: "plugins", lazy: async () => ({ Component: (await import("@/pages/plugins")).PluginsPage }) },
      { path: "feeds", lazy: async () => ({ Component: (await import("@/pages/feeds")).FeedsPage }) },
      { path: "policy/context", lazy: async () => ({ Component: (await import("@/pages/context")).ContextPage }) },
      { path: "policy", lazy: async () => ({ Component: (await import("@/pages/policy")).PolicyPage }) },
      { path: "*", Component: NotFound },
    ],
  },
])

export default function App() {
  return <RouterProvider router={router} />
}
