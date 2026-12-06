import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiError, type Me } from '@/api/client'

export const meKey = ['me'] as const

export function useMe() {
  return useQuery({
    queryKey: meKey,
    queryFn: ({ signal }) => api.get<Me>('/v1/me', signal),
    retry: (n, err) => !(err instanceof ApiError && (err.status === 401 || err.status === 403)) && n < 2,
    staleTime: 5 * 60_000,
  })
}

export function useLogout() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: () => api.post<void>('/auth/logout'),
    onSettled: () => {
      qc.clear()
      window.location.assign('/login')
    },
  })
}

export function useSwitchOrg() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (orgId: string) => api.post<void>('/v1/session/org', { org_id: orgId }),
    onSuccess: () => qc.invalidateQueries(), // everything is org-scoped
  })
}

const rank = { viewer: 1, member: 2, admin: 3, owner: 4 } as const
export type Role = keyof typeof rank

export function canAct(me: Me | undefined, min: Role): boolean {
  return !!me && rank[me.role] >= rank[min]
}
