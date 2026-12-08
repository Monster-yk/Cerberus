import { useQuery } from '@tanstack/react-query'
import { Link } from 'react-router-dom'
import { api, type Finding } from '@/api/client'
import { Card, EmptyState, ErrorMessage, PageHeader, RiskBadge, SeverityBadge, Skeleton } from '@/components/ui'

export type RiskSummary = {
  org_score: number
  open: number
  overdue: number
  repositories: { repository_id: string; repository: string; score: number; open: number; overdue: number }[]
  fix_first: { item: Finding; score: { total: number }; effort: number; priority: number }[]
  sla_days: Record<string, number>
}

/** RiskPage shows org risk, the per-repository breakdown and what to fix first. */
export default function RiskPage() {
  const q = useQuery({ queryKey: ['risk'], queryFn: ({ signal }) => api.get<RiskSummary>('/v1/risk', signal) })
  if (q.isPending) return <Skeleton rows={6} />
  if (q.isError) return <ErrorMessage error={q.error} />
  const r = q.data
  return (
    <>
      <PageHeader title="Risk">
        <a className="text-sm underline" href="/v1/reports/findings.csv?status=open">
          Export CSV
        </a>
        <a className="text-sm underline" href="/v1/reports/summary.html?status=open" target="_blank" rel="noreferrer">
          Printable report
        </a>
      </PageHeader>
      <div className="mb-4 grid gap-4 sm:grid-cols-3">
        <Card title="Organisation risk">
          <p className="text-3xl font-semibold" aria-label="Organisation risk score">
            {r.org_score}
          </p>
        </Card>
        <Card title="Open findings">
          <p className="text-3xl font-semibold">{r.open}</p>
        </Card>
        <Card title="Past SLA">
          <p className={`text-3xl font-semibold ${r.overdue ? 'text-red-600' : ''}`}>{r.overdue}</p>
          <p className="text-xs text-slate-500">
            Critical {r.sla_days.critical}d · High {r.sla_days.high}d · Medium {r.sla_days.medium}d · Low {r.sla_days.low}d
          </p>
        </Card>
      </div>
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Fix first">
          {r.fix_first.length === 0 ? (
            <EmptyState title="Nothing open" />
          ) : (
            <ol className="space-y-2" aria-label="Fix first">
              {r.fix_first.map(({ item, score, effort }) => (
                <li key={item.id} className="flex items-center gap-2 text-sm">
                  <RiskBadge score={score.total} />
                  <SeverityBadge severity={item.severity} />
                  <Link className="min-w-0 flex-1 truncate underline" to={`/findings/${item.id}`}>
                    {item.title}
                  </Link>
                  <span className="text-xs text-slate-500">effort {effort}</span>
                </li>
              ))}
            </ol>
          )}
        </Card>
        <Card title="Repositories">
          <table className="w-full text-sm">
            <thead>
              <tr className="text-left text-slate-500">
                <th className="py-1">Repository</th>
                <th>Risk</th>
                <th>Open</th>
                <th>Overdue</th>
              </tr>
            </thead>
            <tbody>
              {r.repositories.map((x) => (
                <tr key={x.repository_id} className="border-t border-slate-200 dark:border-slate-800">
                  <td className="py-1">{x.repository}</td>
                  <td>
                    <RiskBadge score={x.score} />
                  </td>
                  <td>{x.open}</td>
                  <td className={x.overdue ? 'text-red-600' : ''}>{x.overdue}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </Card>
      </div>
    </>
  )
}
