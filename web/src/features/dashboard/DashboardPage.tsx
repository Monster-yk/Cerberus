import { useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Area, AreaChart, CartesianGrid, Legend, ResponsiveContainer, Tooltip, XAxis, YAxis } from 'recharts'
import { api, type Items, type Overview, type TrendPoint } from '@/api/client'
import { Card, ErrorMessage, PageHeader, Skeleton } from '@/components/ui'

const chartSeverities = ['critical', 'high', 'medium', 'low'] as const
const colors: Record<(typeof chartSeverities)[number], string> = {
  critical: '#b91c1c',
  high: '#ea580c',
  medium: '#d97706',
  low: '#64748b',
}

type Row = { day: string } & Record<(typeof chartSeverities)[number], number>

/** pivot turns (day, severity, open) rows into one row per day for Recharts. */
export function pivot(points: TrendPoint[]): Row[] {
  const byDay = new Map<string, Row>()
  for (const p of points) {
    const row = byDay.get(p.day) ?? { day: p.day, critical: 0, high: 0, medium: 0, low: 0 }
    if (p.severity in colors) row[p.severity as keyof typeof colors] = p.open
    byDay.set(p.day, row)
  }
  return [...byDay.values()].sort((a, b) => a.day.localeCompare(b.day))
}

function Kpi({ label, value, hint }: { label: string; value: string | number; hint?: string }) {
  return (
    <Card>
      <p className="text-sm text-slate-500">{label}</p>
      <p className="mt-1 text-3xl font-semibold tabular-nums">{value}</p>
      {hint && <p className="mt-1 text-xs text-slate-500">{hint}</p>}
    </Card>
  )
}

export default function DashboardPage() {
  const [days, setDays] = useState(30)
  const overview = useQuery({ queryKey: ['overview'], queryFn: ({ signal }) => api.get<Overview>('/v1/dashboard/overview', signal) })
  const trend = useQuery({
    queryKey: ['trend', days],
    queryFn: ({ signal }) => api.get<Items<TrendPoint>>(`/v1/dashboard/trend?days=${days}`, signal),
  })
  const data = useMemo(() => pivot(trend.data?.items ?? []), [trend.data])
  const o = overview.data

  return (
    <>
      <PageHeader title="Overview" />
      {overview.error && <ErrorMessage error={overview.error} />}
      <div className="mb-6 grid grid-cols-2 gap-3 lg:grid-cols-4">
        {o ? (
          <>
            <Kpi label="Open critical" value={o.open_critical} />
            <Kpi label="Open high" value={o.open_high} />
            <Kpi label="New this week" value={o.new_this_week} />
            <Kpi
              label="Mean time to fix"
              value={o.mean_time_to_fix_hours == null ? '—' : `${(o.mean_time_to_fix_hours / 24).toFixed(1)}d`}
              hint={`${o.repos_covered} of ${o.repos_total} repositories scanned`}
            />
          </>
        ) : (
          !overview.error &&
          Array.from({ length: 4 }, (_, i) => (
            <Card key={i}>
              <Skeleton rows={2} />
            </Card>
          ))
        )}
      </div>
      <Card title="Open findings by severity">
        <div className="mb-2 flex justify-end">
          <label className="text-sm">
            <span className="sr-only">Range</span>
            <select className="rounded border border-slate-300 bg-transparent p-1 dark:border-slate-700" value={days} onChange={(e) => setDays(Number(e.target.value))}>
              <option value={7}>7 days</option>
              <option value={30}>30 days</option>
              <option value={90}>90 days</option>
            </select>
          </label>
        </div>
        {trend.isPending ? (
          <Skeleton rows={8} />
        ) : trend.error ? (
          <ErrorMessage error={trend.error} />
        ) : data.length === 0 ? (
          <p className="py-12 text-center text-sm text-slate-500">No scans in this period yet.</p>
        ) : (
          <div className="h-72" role="img" aria-label={`Open findings per day over the last ${days} days`}>
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={data}>
                <CartesianGrid strokeDasharray="3 3" strokeOpacity={0.3} />
                <XAxis dataKey="day" tick={{ fontSize: 12 }} />
                <YAxis allowDecimals={false} tick={{ fontSize: 12 }} />
                <Tooltip />
                <Legend />
                {chartSeverities.map((s) => (
                  <Area key={s} type="monotone" dataKey={s} stackId="1" stroke={colors[s]} fill={colors[s]} fillOpacity={0.5} />
                ))}
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </Card>
    </>
  )
}
