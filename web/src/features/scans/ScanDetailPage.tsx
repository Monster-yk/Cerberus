import { lazy, Suspense, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Link, useParams } from 'react-router-dom'
import { api, type Finding, type FindingPage, type Items, type Package, type Schemas } from '@/api/client'
import { Card, cx, ErrorMessage, inputClass, PageHeader, Skeleton, StatusBadge } from '@/components/ui'
import { shortSha } from '@/lib/format'
import { useScanStream } from './useScanStream'

const DependencyGraph = lazy(() => import('./DependencyGraph'))

export default function ScanDetailPage() {
  const { id } = useParams()
  const scan = useQuery({
    queryKey: ['scans', 'one', id],
    queryFn: ({ signal }) => api.get<Schemas['Scan']>(`/v1/scans/${id}`, signal),
  })
  const live = scan.data?.status === 'queued' || scan.data?.status === 'running'
  const { progress, connected } = useScanStream(id, live)
  const status = progress?.status ?? scan.data?.status
  const [tab, setTab] = useState<'deps' | 'graph'>('deps')

  const pkgs = useQuery({
    queryKey: ['packages', id],
    queryFn: ({ signal }) => api.get<Items<Package>>(`/v1/scans/${id}/packages`, signal),
    enabled: !!id && !live,
  })
  const vulns = useQuery({
    queryKey: ['findings', 'scan', id, 'deps'],
    queryFn: ({ signal }) => api.get<FindingPage>(`/v1/findings?scan_id=${id}&scanner=deps&limit=500`, signal),
    enabled: !!id && !live,
  })

  if (scan.isPending) return <Skeleton />
  if (scan.error) return <ErrorMessage error={scan.error} />

  return (
    <>
      <PageHeader title={`Scan ${shortSha(scan.data.commit_sha)}`}>
        {status && <StatusBadge status={status} />}
        <Link className="text-sm text-indigo-700 hover:underline dark:text-indigo-300" to={`/findings?scan_id=${id}`}>
          View findings
        </Link>
      </PageHeader>
      {live && (
        <Card className="mb-4">
          <p className="text-sm" aria-live="polite">
            {progress ? `${progress.jobs_done} of ${progress.jobs_total} scanners finished · ${progress.findings} findings so far` : 'Waiting for the scan to start…'}
          </p>
          <div className="mt-2 h-2 rounded bg-slate-200 dark:bg-slate-800">
            <progress
              className="sr-only"
              value={progress?.jobs_done ?? 0}
              max={Math.max(1, progress?.jobs_total ?? 1)}
              aria-label="Scan progress"
            />
            <div
              className="h-2 rounded bg-indigo-600 transition-all"
              style={{ width: `${progress && progress.jobs_total ? (100 * progress.jobs_done) / progress.jobs_total : 5}%` }}
            />
          </div>
          {!connected && <p className="mt-1 text-xs text-slate-500">Reconnecting…</p>}
        </Card>
      )}
      {!live && (
        <Card>
          <div role="tablist" aria-label="Dependencies" className="mb-3 flex gap-2">
            {(['deps', 'graph'] as const).map((t) => (
              <button
                key={t}
                role="tab"
                type="button"
                aria-selected={tab === t}
                onClick={() => setTab(t)}
                className={cx('rounded px-3 py-1 text-sm', tab === t ? 'bg-slate-900 text-white dark:bg-white dark:text-slate-900' : 'hover:bg-slate-100 dark:hover:bg-slate-800')}
              >
                {t === 'deps' ? 'Dependencies' : 'Graph'}
              </button>
            ))}
          </div>
          {pkgs.isPending ? (
            <Skeleton />
          ) : pkgs.error ? (
            <ErrorMessage error={pkgs.error} />
          ) : tab === 'deps' ? (
            <DepsTable pkgs={pkgs.data.items} vulns={vulns.data?.items ?? []} />
          ) : (
            <Suspense fallback={<Skeleton />}>
              <DependencyGraph pkgs={pkgs.data.items} vulns={vulns.data?.items ?? []} />
            </Suspense>
          )}
        </Card>
      )}
    </>
  )
}

/** vulnerableNames maps "name@version" to its vulnerability findings. */
export function vulnerableNames(vulns: Finding[]): Map<string, Finding[]> {
  const m = new Map<string, Finding[]>()
  for (const v of vulns) {
    // Dependency findings use the package coordinate as their title prefix: "name@version: ...".
    const key = v.title.split(':')[0]?.trim() ?? ''
    if (!key.includes('@')) continue
    m.set(key, [...(m.get(key) ?? []), v])
  }
  return m
}

function DepsTable({ pkgs, vulns }: { pkgs: Package[]; vulns: Finding[] }) {
  const [q, setQ] = useState('')
  const vulnMap = useMemo(() => vulnerableNames(vulns), [vulns])
  const rows = useMemo(() => {
    const needle = q.toLowerCase()
    return pkgs.filter((p) => !needle || p.name.toLowerCase().includes(needle) || p.license.toLowerCase().includes(needle))
  }, [pkgs, q])
  if (pkgs.length === 0) return <p className="text-sm text-slate-500">No dependencies recorded for this scan.</p>
  return (
    <>
      <input type="search" aria-label="Search dependencies" placeholder="Search packages or licenses…" className={cx(inputClass, 'mb-2 w-full max-w-sm')} value={q} onChange={(e) => setQ(e.target.value)} />
      <div className="max-h-[32rem] overflow-auto">
        <table className="w-full text-left text-sm">
          <thead className="sticky top-0 bg-white dark:bg-slate-900">
            <tr>
              {['Package', 'Version', 'Ecosystem', 'License', 'Type', 'Vulnerabilities'].map((h) => (
                <th key={h} scope="col" className="px-2 py-1 font-semibold">
                  {h}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((p) => {
              const vs = vulnMap.get(`${p.name}@${p.version}`) ?? []
              return (
                <tr key={p.id} className="border-t border-slate-100 dark:border-slate-800">
                  <td className="px-2 py-1 font-mono">{p.name}</td>
                  <td className="px-2 py-1 font-mono">{p.version}</td>
                  <td className="px-2 py-1">{p.ecosystem}</td>
                  <td className="px-2 py-1">{p.license || '—'}</td>
                  <td className="px-2 py-1">{p.direct ? 'direct' : 'transitive'}{p.dev ? ' (dev)' : ''}</td>
                  <td className="px-2 py-1">
                    {vs.length === 0
                      ? '—'
                      : vs.map((v) => (
                          <Link key={v.id} to={`/findings/${v.id}`} className="mr-2 text-red-700 hover:underline dark:text-red-300">
                            {v.rule_id}
                          </Link>
                        ))}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      </div>
    </>
  )
}
