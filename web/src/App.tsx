import { createBrowserRouter, Link, RouterProvider } from "react-router"

import { Layout } from "@/components/layout"
import { EmptyState, LoadingRows } from "@/components/states"

function NotFound() {
  return (
    <EmptyState title="No such page">
      <Link to="/" className="underline">
        Back to the overview
      </Link>
    </EmptyState>
  )
}

// Pages are loaded on demand; the charts library is only needed on the
// overview.
const router = createBrowserRouter([
  {
    element: <Layout />,
    HydrateFallback: () => <LoadingRows />,
    children: [
      { index: true, lazy: async () => ({ Component: (await import("@/pages/overview")).OverviewPage }) },
      { path: "messages", lazy: async () => ({ Component: (await import("@/pages/messages")).MessagesPage }) },
      { path: "messages/:id", lazy: async () => ({ Component: (await import("@/pages/message")).MessagePage }) },
      { path: "quarantine", lazy: async () => ({ Component: (await import("@/pages/quarantine")).QuarantinePage }) },
      { path: "rules", lazy: async () => ({ Component: (await import("@/pages/rules")).RulesPage }) },
      { path: "plugins", lazy: async () => ({ Component: (await import("@/pages/plugins")).PluginsPage }) },
      { path: "feeds", lazy: async () => ({ Component: (await import("@/pages/feeds")).FeedsPage }) },
      { path: "policy", lazy: async () => ({ Component: (await import("@/pages/policy")).PolicyPage }) },
      { path: "*", Component: NotFound },
    ],
  },
])

export default function App() {
  return <RouterProvider router={router} />
}
