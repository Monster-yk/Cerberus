import { useQuery } from '@tanstack/react-query'
import { Link, useSearchParams } from 'react-router-dom'
import { api, qs, type Items, type ScanRow } from '@/api/client'
import { Button, EmptyState, ErrorMessage, inputClass, PageHeader, Skeleton, StatusBadge } from '@/components/ui'
import { duration, shortSha, timeAgo } from '@/lib/format'

const PAGE = 50

export function commitURL(s: Pick<ScanRow, 'repository' | 'commit_sha'>) {
  return `https://github.com/${s.repository}/commit/${s.commit_sha}`
}

export default function ScansPage() {
  const [params, setParams] = useSearchParams()
  const status = params.get('status') ?? ''
  const offset = Number(params.get('offset') ?? 0) || 0
  const q = useQuery({
    queryKey: ['scans', status, offset],
    queryFn: ({ signal }) => api.get<Items<ScanRow>>(`/v1/scan-history${qs({ status, limit: PAGE, offset })}`, signal),
    refetchInterval: (query) => (query.state.data?.items.some((s) => s.status === 'queued' || s.status === 'running') ? 5000 : false),
  })
  const set = (k: string, v: string) => {
    const next = new URLSearchParams(params)
    if (v) next.set(k, v)
    else next.delete(k)
    if (k !== 'offset') next.delete('offset')
    setParams(next)
  }

  return (
    <>
      <PageHeader title="Scans">
        <label className="text-sm">
          <span className="sr-only">Status</span>
          <select className={inputClass} value={status} onChange={(e) => set('status', e.target.value)}>
            <option value="">All statuses</option>
            {['queued', 'running', 'succeeded', 'failed', 'cancelled'].map((s) => (
              <option key={s}>{s}</option>
            ))}
          </select>
        </label>
      </PageHeader>
      {q.isPending ? (
        <Skeleton />
      ) : q.error ? (
        <ErrorMessage error={q.error} />
      ) : q.data.items.length === 0 ? (
        <EmptyState title="No scans">Open a pull request on a connected repository to trigger one.</EmptyState>
      ) : (
        <>
          <div className="overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
            <table className="w-full text-left text-sm">
              <thead className="bg-slate-50 dark:bg-slate-900">
                <tr>
                  {['Status', 'Repository', 'Commit', 'Trigger', 'Findings', 'Duration', 'Started'].map((h) => (
                    <th key={h} scope="col" className="px-3 py-2 font-semibold">
                      {h}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {q.data.items.map((s) => (
                  <tr key={s.id} className="border-t border-slate-200 dark:border-slate-800">
                    <td className="px-3 py-2">
                      <Link to={`/scans/${s.id}`} className="hover:underline">
                        <StatusBadge status={s.status} />
                      </Link>
                    </td>
                    <td className="px-3 py-2">{s.repository}</td>
                    <td className="px-3 py-2 font-mono">
                      <a href={commitURL(s)} target="_blank" rel="noreferrer noopener" className="text-indigo-700 hover:underline dark:text-indigo-300">
                        {shortSha(s.commit_sha)}
                      </a>
                    </td>
                    <td className="px-3 py-2">{s.pr_number ? `PR #${s.pr_number}` : s.trigger}</td>
                    <td className="px-3 py-2 tabular-nums">{s.findings}</td>
                    <td className="px-3 py-2 tabular-nums">{duration(s.started_at, s.finished_at)}</td>
                    <td className="px-3 py-2 text-slate-500">{timeAgo(s.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <div className="mt-3 flex justify-end gap-2">
            <Button disabled={offset === 0} onClick={() => set('offset', String(Math.max(0, offset - PAGE)))}>
              Previous
            </Button>
            <Button disabled={q.data.items.length < PAGE} onClick={() => set('offset', String(offset + PAGE))}>
              Next
            </Button>
          </div>
        </>
      )}
    </>
  )
}
