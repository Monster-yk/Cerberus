import { useState } from 'react'
import { useInfiniteQuery } from '@tanstack/react-query'
import { api, qs, type AuditEntry, type Items } from '@/api/client'
import { Button, EmptyState, ErrorMessage, inputClass, PageHeader, Skeleton } from '@/components/ui'

const ACTIONS = ['', 'finding.triage', 'finding.bulk_triage', 'api_key.create', 'api_key.revoke', 'rule.toggle', 'repository.settings', 'settings.notifications']

export default function AuditPage() {
  const [action, setAction] = useState('')
  const q = useInfiniteQuery({
    queryKey: ['audit', action],
    initialPageParam: undefined as number | undefined,
    queryFn: ({ pageParam, signal }) => api.get<Items<AuditEntry>>(`/v1/audit${qs({ action, before: pageParam, limit: 50 })}`, signal),
    getNextPageParam: (last) => (last.items.length === 50 ? last.items[last.items.length - 1]?.id : undefined),
  })
  const rows = q.data?.pages.flatMap((p) => p.items) ?? []

  return (
    <>
      <PageHeader title="Audit log">
        <label className="text-sm">
          <span className="sr-only">Action</span>
          <select className={inputClass} value={action} onChange={(e) => setAction(e.target.value)}>
            {ACTIONS.map((a) => (
              <option key={a} value={a}>
                {a || 'All actions'}
              </option>
            ))}
          </select>
        </label>
      </PageHeader>
      {q.isPending ? (
        <Skeleton />
      ) : q.error ? (
        <ErrorMessage error={q.error} />
      ) : rows.length === 0 ? (
        <EmptyState title="Nothing recorded yet" />
      ) : (
        <>
          <div className="overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 dark:bg-slate-900">
                <tr>
                  {['When', 'Who', 'Action', 'Target', 'Details', 'IP'].map((h) => (
                    <th key={h} scope="col" className="px-3 py-2">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {rows.map((e) => (
                  <tr key={e.id} className="border-t border-slate-200 align-top dark:border-slate-800">
                    <td className="px-3 py-2 whitespace-nowrap">{new Date(e.created_at).toLocaleString()}</td>
                    <td className="px-3 py-2">{e.actor || (e.api_key ? 'API key' : 'system')}</td>
                    <td className="px-3 py-2 font-mono">{e.action}</td>
                    <td className="px-3 py-2">
                      {e.target_type} <span className="font-mono text-xs text-slate-500">{e.target_id}</span>
                    </td>
                    <td className="px-3 py-2 font-mono text-xs">{JSON.stringify(e.metadata)}</td>
                    <td className="px-3 py-2">{e.ip}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          {q.hasNextPage && (
            <Button className="mt-3" disabled={q.isFetchingNextPage} onClick={() => void q.fetchNextPage()}>
              Load more
            </Button>
          )}
        </>
      )}
    </>
  )
}
