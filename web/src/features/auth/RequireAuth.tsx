import type { ReactNode } from 'react'
import { Navigate, useLocation } from 'react-router-dom'
import { ApiError } from '@/api/client'
import { ErrorMessage, Skeleton } from '@/components/ui'
import { useMe } from './useMe'

/** RequireAuth sends signed-out users to /login and keeps everyone else on the page. */
export function RequireAuth({ children }: { children: ReactNode }) {
  const me = useMe()
  const loc = useLocation()
  if (me.isPending) {
    return (
      <div className="p-8">
        <Skeleton rows={3} />
      </div>
    )
  }
  if (me.error instanceof ApiError && me.error.status === 401) {
    return <Navigate to="/login" replace state={{ from: loc.pathname }} />
  }
  if (me.error instanceof ApiError && me.error.status === 403) {
    return <Navigate to="/login?reason=no-org" replace />
  }
  if (me.error) return <ErrorMessage error={me.error} />
  return <>{children}</>
}
