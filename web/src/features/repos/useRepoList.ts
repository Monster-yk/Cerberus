import { useQuery } from '@tanstack/react-query'
import { api, type Items, type RepoSummary } from '@/api/client'

export function useRepoList() {
  return useQuery({
    queryKey: ['repo-summaries'],
    queryFn: ({ signal }) => api.get<Items<RepoSummary>>('/v1/dashboard/repositories', signal),
  })
}
