import { lazy, Suspense } from 'react'
import { createBrowserRouter, RouterProvider } from 'react-router-dom'
import { Skeleton } from '@/components/ui'
import { RequireAuth } from '@/features/auth/RequireAuth'
import LoginPage from '@/features/auth/LoginPage'
import AppLayout from '@/layout/AppLayout'

// Route-level code splitting: each page is its own chunk.
const DashboardPage = lazy(() => import('@/features/dashboard/DashboardPage'))
const ReposPage = lazy(() => import('@/features/repos/ReposPage'))
const RepoSettingsPage = lazy(() => import('@/features/repos/RepoSettingsPage'))
const ScansPage = lazy(() => import('@/features/scans/ScansPage'))
const ScanDetailPage = lazy(() => import('@/features/scans/ScanDetailPage'))
const FindingsPage = lazy(() => import('@/features/findings/FindingsPage'))
const FindingDetailPage = lazy(() => import('@/features/findings/FindingDetailPage'))
const RulesPage = lazy(() => import('@/features/rules/RulesPage'))
const NotificationsPage = lazy(() => import('@/features/admin/NotificationsPage'))
const APIKeysPage = lazy(() => import('@/features/admin/APIKeysPage'))
const AuditPage = lazy(() => import('@/features/admin/AuditPage'))
const RiskPage = lazy(() => import('@/features/governance/RiskPage'))
const PoliciesPage = lazy(() => import('@/features/governance/PoliciesPage'))
const MembersPage = lazy(() => import('@/features/governance/MembersPage'))
const NotFound = () => <p className="text-slate-500">Page not found.</p>

const page = (el: React.ReactNode) => <Suspense fallback={<Skeleton rows={6} />}>{el}</Suspense>

export const routes = [
  { path: '/login', element: <LoginPage /> },
  {
    path: '/',
    element: (
      <RequireAuth>
        <AppLayout />
      </RequireAuth>
    ),
    children: [
      { index: true, element: page(<DashboardPage />) },
      { path: 'repositories', element: page(<ReposPage />) },
      { path: 'repositories/:id/settings', element: page(<RepoSettingsPage />) },
      { path: 'scans', element: page(<ScansPage />) },
      { path: 'scans/:id', element: page(<ScanDetailPage />) },
      { path: 'findings', element: page(<FindingsPage />) },
      { path: 'findings/:id', element: page(<FindingDetailPage />) },
      { path: 'rules', element: page(<RulesPage />) },
      { path: 'settings/notifications', element: page(<NotificationsPage />) },
      { path: 'settings/api-keys', element: page(<APIKeysPage />) },
      { path: 'settings/audit', element: page(<AuditPage />) },
      { path: 'risk', element: page(<RiskPage />) },
      { path: 'policies', element: page(<PoliciesPage />) },
      { path: 'settings/members', element: page(<MembersPage />) },
      { path: '*', element: <NotFound /> },
    ],
  },
]

export default function App() {
  return <RouterProvider router={createBrowserRouter(routes)} />
}
