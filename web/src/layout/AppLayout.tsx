import { useState } from 'react'
import { NavLink, Outlet } from 'react-router-dom'
import { Button, cx, ErrorBoundary } from '@/components/ui'
import { canAct, useLogout, useMe, useSwitchOrg } from '@/features/auth/useMe'
import { getTheme, setTheme, type Theme } from '@/lib/theme'

const nav = [
  { to: '/', label: 'Overview', end: true },
  { to: '/repositories', label: 'Repositories' },
  { to: '/scans', label: 'Scans' },
  { to: '/findings', label: 'Findings' },
  { to: '/risk', label: 'Risk' },
  { to: '/rules', label: 'Rules' },
  { to: '/policies', label: 'Policies' },
]
const adminNav = [
  { to: '/settings/members', label: 'Members' },
  { to: '/settings/notifications', label: 'Notifications' },
  { to: '/settings/api-keys', label: 'API keys' },
  { to: '/settings/audit', label: 'Audit log' },
]

function Link({ to, label, end, onClick }: { to: string; label: string; end?: boolean; onClick: () => void }) {
  return (
    <NavLink
      to={to}
      end={end ?? false}
      onClick={onClick}
      className={({ isActive }) =>
        cx(
          'block rounded-md px-3 py-2 text-sm font-medium',
          isActive ? 'bg-slate-900 text-white dark:bg-slate-100 dark:text-slate-900' : 'text-slate-700 hover:bg-slate-100 dark:text-slate-300 dark:hover:bg-slate-800',
        )
      }
    >
      {label}
    </NavLink>
  )
}

export default function AppLayout() {
  const me = useMe().data
  const logout = useLogout()
  const switchOrg = useSwitchOrg()
  const [open, setOpen] = useState(false)
  const [theme, setThemeState] = useState<Theme>(getTheme())
  const close = () => setOpen(false)

  return (
    <div className="min-h-screen md:grid md:grid-cols-[14rem_1fr]">
      <a href="#main" className="sr-only focus:not-sr-only focus:absolute focus:p-2">
        Skip to content
      </a>
      <header className="flex items-center justify-between border-b border-slate-200 p-3 md:hidden dark:border-slate-800">
        <span className="font-semibold">Cerberus</span>
        <Button variant="ghost" aria-expanded={open} aria-controls="sidebar" onClick={() => setOpen((o) => !o)}>
          Menu
        </Button>
      </header>
      <aside
        id="sidebar"
        className={cx('border-r border-slate-200 p-3 dark:border-slate-800 md:block md:min-h-screen', open ? 'block' : 'hidden')}
        aria-label="Main navigation"
      >
        <div className="mb-4 hidden items-center gap-2 px-2 md:flex">
          <img src="/favicon.svg" alt="" className="size-6" />
          <span className="font-semibold">Cerberus</span>
        </div>
        {me && me.orgs.length > 1 && (
          <label className="mb-3 block px-2 text-xs text-slate-500">
            Organization
            <select
              className="mt-1 w-full rounded-md border border-slate-300 bg-transparent p-1 text-sm dark:border-slate-700"
              value={me.org_id}
              onChange={(e) => switchOrg.mutate(e.target.value)}
            >
              {me.orgs.map((o) => (
                <option key={o.id} value={o.id}>
                  {o.name}
                </option>
              ))}
            </select>
          </label>
        )}
        <nav className="space-y-1">
          {nav.map((n) => (
            <Link key={n.to} {...n} onClick={close} />
          ))}
          {canAct(me, 'admin') && (
            <>
              <p className="px-3 pt-4 pb-1 text-xs font-semibold tracking-wide text-slate-500 uppercase">Settings</p>
              {adminNav.map((n) => (
                <Link key={n.to} {...n} onClick={close} />
              ))}
            </>
          )}
        </nav>
        <div className="mt-6 space-y-2 border-t border-slate-200 px-2 pt-4 text-sm dark:border-slate-800">
          {me?.login && (
            <div className="flex items-center gap-2">
              {me.avatar_url && <img src={me.avatar_url} alt="" className="size-6 rounded-full" />}
              <span className="truncate">{me.login}</span>
              <span className="text-xs text-slate-500">({me.role})</span>
            </div>
          )}
          <label className="flex items-center justify-between gap-2 text-slate-600 dark:text-slate-400">
            Theme
            <select
              className="rounded border border-slate-300 bg-transparent p-0.5 dark:border-slate-700"
              value={theme}
              onChange={(e) => {
                const t = e.target.value as Theme
                setTheme(t)
                setThemeState(t)
              }}
            >
              <option value="system">System</option>
              <option value="light">Light</option>
              <option value="dark">Dark</option>
            </select>
          </label>
          {me?.id && (
            <Button variant="ghost" className="w-full justify-start px-0" onClick={() => logout.mutate()}>
              Sign out
            </Button>
          )}
        </div>
      </aside>
      <main id="main" className="min-w-0 p-4 md:p-6">
        <ErrorBoundary>
          <Outlet />
        </ErrorBoundary>
      </main>
    </div>
  )
}
