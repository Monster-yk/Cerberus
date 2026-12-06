import { useMemo, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type Items, type RepoSettings, type Rule } from '@/api/client'
import { EmptyState, ErrorMessage, inputClass, PageHeader, SeverityBadge, Skeleton } from '@/components/ui'
import { canAct, useMe } from '@/features/auth/useMe'
import { useRepoList } from '@/features/repos/useRepoList'

export default function RulesPage() {
  const me = useMe().data
  const repos = useRepoList()
  const [repoId, setRepoId] = useState('')
  const qc = useQueryClient()
  const rules = useQuery({ queryKey: ['rules'], queryFn: ({ signal }) => api.get<Items<Rule>>('/v1/rules', signal), staleTime: Infinity })
  const settings = useQuery({
    queryKey: ['repo-settings', repoId],
    queryFn: ({ signal }) => api.get<RepoSettings>(`/v1/repositories/${repoId}/settings`, signal),
    enabled: !!repoId,
  })
  const disabled = useMemo(() => new Set(settings.data?.disabled_rules ?? []), [settings.data])
  const toggle = useMutation({
    mutationFn: ({ rule, enabled }: { rule: string; enabled: boolean }) =>
      api.put<void>(`/v1/repositories/${repoId}/rules/${encodeURIComponent(rule)}`, { enabled }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['repo-settings', repoId] }),
  })
  const admin = canAct(me, 'admin')

  return (
    <>
      <PageHeader title="Rules">
        <label className="text-sm">
          <span className="sr-only">Repository</span>
          <select className={inputClass} value={repoId} onChange={(e) => setRepoId(e.target.value)}>
            <option value="">Choose a repository to toggle rules…</option>
            {repos.data?.items.map((r) => (
              <option key={r.id} value={r.id}>
                {r.name}
              </option>
            ))}
          </select>
        </label>
      </PageHeader>
      {toggle.error && <ErrorMessage error={toggle.error} />}
      {rules.isPending ? (
        <Skeleton />
      ) : rules.error ? (
        <ErrorMessage error={rules.error} />
      ) : rules.data.items.length === 0 ? (
        <EmptyState title="No rules" />
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 dark:bg-slate-900">
              <tr>
                <th scope="col" className="px-3 py-2">Rule</th>
                <th scope="col" className="px-3 py-2">Scanner</th>
                <th scope="col" className="px-3 py-2">Severity</th>
                <th scope="col" className="px-3 py-2">Description</th>
                <th scope="col" className="px-3 py-2">Enabled</th>
              </tr>
            </thead>
            <tbody>
              {rules.data.items.map((r) => (
                <tr key={r.id} className="border-t border-slate-200 dark:border-slate-800">
                  <td className="px-3 py-2 font-mono">{r.id}</td>
                  <td className="px-3 py-2">{r.scanner}</td>
                  <td className="px-3 py-2">
                    <SeverityBadge severity={r.severity} />
                  </td>
                  <td className="px-3 py-2">{r.description}</td>
                  <td className="px-3 py-2">
                    <input
                      type="checkbox"
                      role="switch"
                      aria-label={`Enable ${r.id}`}
                      disabled={!repoId || !admin || toggle.isPending || settings.isPending}
                      checked={!disabled.has(r.id)}
                      onChange={(e) => toggle.mutate({ rule: r.id, enabled: e.target.checked })}
                    />
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
      {!admin && <p className="mt-2 text-sm text-slate-500">Only admins can change rules.</p>}
    </>
  )
}
