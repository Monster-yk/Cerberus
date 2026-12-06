import { useQuery } from '@tanstack/react-query'
import {
  columnFilteringFeature,
  createColumnHelper,
  createFilteredRowModel,
  createSortedRowModel,
  filterFn_includesString,
  globalFilteringFeature,
  rowSortingFeature,
  sortFn_alphanumeric,
  sortFn_basic,
  tableFeatures,
  useTable,
} from '@tanstack/react-table'
import { Link } from 'react-router-dom'
import { api, type Items, type RepoSummary } from '@/api/client'
import { EmptyState, ErrorMessage, inputClass, PageHeader, RiskBadge, Skeleton, StatusBadge } from '@/components/ui'
import { riskScore, timeAgo } from '@/lib/format'

type Row = RepoSummary & { risk: number }

const features = tableFeatures({
  columnFilteringFeature,
  globalFilteringFeature,
  rowSortingFeature,
  filteredRowModel: createFilteredRowModel(),
  sortedRowModel: createSortedRowModel(),
  filterFns: { includesString: filterFn_includesString },
  sortFns: { alphanumeric: sortFn_alphanumeric, basic: sortFn_basic },
})
const helper = createColumnHelper<typeof features, Row>()
const columns = helper.columns([
  helper.accessor('name', {
    header: 'Repository',
    sortFn: 'alphanumeric',
    cell: (c) => <span className="font-medium">{c.getValue()}</span>,
  }),
  helper.accessor('risk', { header: 'Risk', sortFn: 'basic', enableGlobalFilter: false, cell: (c) => <RiskBadge score={c.getValue()} /> }),
  helper.accessor('open_findings', { header: 'Open findings', sortFn: 'basic', enableGlobalFilter: false }),
  helper.accessor('critical', { header: 'Critical', sortFn: 'basic', enableGlobalFilter: false }),
  helper.accessor('high', { header: 'High', sortFn: 'basic', enableGlobalFilter: false }),
  helper.accessor('last_scan_at', {
    header: 'Last scan',
    sortFn: 'basic',
    enableGlobalFilter: false,
    cell: (c) => (
      <span className="flex items-center gap-2">
        {c.row.original.last_status && <StatusBadge status={c.row.original.last_status} />}
        <span className="text-slate-500">{timeAgo(c.getValue())}</span>
      </span>
    ),
  }),
  helper.display({
    id: 'actions',
    header: () => <span className="sr-only">Actions</span>,
    cell: (c) => (
      <span className="flex gap-3 text-sm">
        <Link className="text-indigo-700 hover:underline dark:text-indigo-300" to={`/findings?repository_id=${c.row.original.id}`}>
          Findings
        </Link>
        <Link className="text-indigo-700 hover:underline dark:text-indigo-300" to={`/repositories/${c.row.original.id}/settings`}>
          Settings
        </Link>
      </span>
    ),
  }),
])
const empty: Row[] = []

export default function ReposPage() {
  const q = useQuery({
    queryKey: ['repo-summaries'],
    queryFn: ({ signal }) => api.get<Items<RepoSummary>>('/v1/dashboard/repositories', signal),
    select: (d) => d.items.map((r) => ({ ...r, risk: riskScore(r) })),
  })
  const table = useTable({ features, columns, data: q.data ?? empty, initialState: { sorting: [{ id: 'risk', desc: true }] } })

  return (
    <>
      <PageHeader title="Repositories">
        <input
          type="search"
          aria-label="Search repositories"
          placeholder="Search…"
          className={inputClass}
          onChange={(e) => table.setGlobalFilter(e.target.value)}
        />
      </PageHeader>
      {q.isPending ? (
        <Skeleton />
      ) : q.error ? (
        <ErrorMessage error={q.error} />
      ) : q.data.length === 0 ? (
        <EmptyState title="No repositories yet">Install the GitHub App on a repository to start scanning.</EmptyState>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 dark:bg-slate-900">
              {table.getHeaderGroups().map((g) => (
                <tr key={g.id}>
                  {g.headers.map((h) => {
                    const sorted = h.column.getIsSorted()
                    return (
                      <th
                        key={h.id}
                        scope="col"
                        className="px-3 py-2 font-semibold"
                        aria-sort={sorted === 'asc' ? 'ascending' : sorted === 'desc' ? 'descending' : undefined}
                      >
                        {h.column.getCanSort() ? (
                          <button type="button" className="inline-flex items-center gap-1" onClick={h.column.getToggleSortingHandler()}>
                            <table.FlexRender header={h} />
                            <span aria-hidden>{sorted === 'asc' ? '▲' : sorted === 'desc' ? '▼' : ''}</span>
                          </button>
                        ) : (
                          <table.FlexRender header={h} />
                        )}
                      </th>
                    )
                  })}
                </tr>
              ))}
            </thead>
            <tbody>
              {table.getRowModel().rows.map((row) => (
                <tr key={row.id} className="border-t border-slate-200 dark:border-slate-800">
                  {row.getAllCells().map((cell) => (
                    <td key={cell.id} className="px-3 py-2">
                      <table.FlexRender cell={cell} />
                    </td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}
