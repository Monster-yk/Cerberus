import { useMutation, useQueryClient } from '@tanstack/react-query'
import { api, type Finding, type TriageStatus } from '@/api/client'

export function useTriage(id: string) {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: { status: TriageStatus; comment: string }) => api.patch<Finding>(`/v1/findings/${id}`, body),
    onSuccess: (f) => {
      qc.setQueryData(['finding', id], f)
      void qc.invalidateQueries({ queryKey: ['findings'] })
      void qc.invalidateQueries({ queryKey: ['finding-events', id] })
      void qc.invalidateQueries({ queryKey: ['overview'] })
    },
  })
}

export function useBulkTriage() {
  const qc = useQueryClient()
  return useMutation({
    mutationFn: (body: { ids: string[]; status: TriageStatus; comment?: string }) => api.post<{ updated: number }>('/v1/findings/bulk', body),
    onSuccess: () => {
      void qc.invalidateQueries({ queryKey: ['findings'] })
      void qc.invalidateQueries({ queryKey: ['overview'] })
    },
  })
}
