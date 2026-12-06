import { useEffect, useRef, useState } from 'react'
import { keepPreviousData, useQuery } from '@tanstack/react-query'
import { useVirtualizer } from '@tanstack/react-virtual'
import { Link, useSearchParams } from 'react-router-dom'
import { api, qs, SEVERITIES, STATUSES, type FindingPage, type TriageStatus } from '@/api/client'
import { Button, cx, EmptyState, ErrorMessage, inputClass, PageHeader, SeverityBadge, Skeleton, StatusBadge } from '@/components/ui'
import { canAct, useMe } from '@/features/auth/useMe'
import { label } from '@/lib/format'
import { readFilters, SCANNERS, toggle, writeFilters, type Filters } from './filters'
import { useBulkTriage } from './hooks'

const PAGE = 200
const ROW_HEIGHT = 44

function Chips({ name, options, value, onChange }: { name: string; options: readonly string[]; value: string[]; onChange: (v: string[]) => void }) {
  return (
    <fieldset className="flex flex-wrap items-center gap-1">
      <legend className="sr-only">{name}</legend>
      {options.map((o) => (
        <button
          key={o}
          type="button"
          aria-pressed={value.includes(o)}
          onClick={() => onChange(toggle(value, o))}
          className={cx(
            'rounded-full border px-2 py-0.5 text-xs capitalize',
            value.includes(o) ? 'border-slate-900 bg-slate-900 text-white dark:border-white dark:bg-white dark:text-slate-900' : 'border-slate-300 dark:border-slate-700',
          )}
        >
          {label(o)}
        </button>
      ))}
    </fieldset>
  )
}

export default function FindingsPage() {
  const [params, setParams] = useSearchParams()
  const f = readFilters(params)
  const set = (patch: Partial<Filters>) => setParams(writeFilters({ ...f, offset: 0, ...patch }))
  const me = useMe().data
  const [selected, setSelected] = useState<Set<string>>(new Set())
  const [bulkStatus, setBulkStatus] = useState<TriageStatus>('false_positive')
  const bulk = useBulkTriage()

  // Debounce the search box so typing doesn't fire a request per key.
  const [search, setSearch] = useState(f.q)
  useEffect(() => {
    const t = setTimeout(() => {
      if (search !== f.q) set({ q: search })
    }, 300)
    return () => clearTimeout(t)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [search])

  const query = qs({
    severity: f.severity.join(','),
    status: f.status.join(','),
    scanner: f.scanner.join(','),
    q: f.q,
    sort: f.sort,
    repository_id: f.repository_id,
    scan_id: f.scan_id,
    limit: PAGE,
    offset: f.offset,
  })
  const q = useQuery({
    queryKey: ['findings', query],
    queryFn: ({ signal }) => api.get<FindingPage>(`/v1/findings${query}`, signal),
    placeholderData: keepPreviousData,
  })
  useEffect(() => setSelected(new Set()), [query])

  const items = q.data?.items ?? []
  const parentRef = useRef<HTMLDivElement>(null)
  const virt = useVirtualizer({ count: items.length, getScrollElement: () => parentRef.current, estimateSize: () => ROW_HEIGHT, overscan: 10 })
  const allSelected = items.length > 0 && items.every((i) => selected.has(i.id))
  const canTriage = canAct(me, 'member')

  return (
    <>
      <PageHeader title="Findings">
        <label className="text-sm">
          <span className="sr-only">Sort</span>
          <select className={inputClass} value={f.sort} onChange={(e) => set({ sort: e.target.value })}>
            <option value="-severity">Most severe</option>
            <option value="-created_at">Newest</option>
            <option value="created_at">Oldest</option>
            <option value="repository">Repository</option>
            <option value="file">File</option>
            <option value="rule">Rule</option>
          </select>
        </label>
        <input type="search" aria-label="Search findings" placeholder="Title, rule or file…" className={inputClass} value={search} onChange={(e) => setSearch(e.target.value)} />
      </PageHeader>

      <div className="mb-3 space-y-2">
        <Chips name="Severity" options={SEVERITIES} value={f.severity} onChange={(v) => set({ severity: v })} />
        <Chips name="Status" options={STATUSES} value={f.status} onChange={(v) => set({ status: v })} />
        <Chips name="Scanner" options={SCANNERS} value={f.scanner} onChange={(v) => set({ scanner: v })} />
        {(f.repository_id || f.scan_id) && (
          <p className="text-xs text-slate-500">
            Filtered to one {f.scan_id ? 'scan' : 'repository'}.{' '}
            <button type="button" className="underline" onClick={() => set({ repository_id: '', scan_id: '' })}>
              Clear
            </button>
          </p>
        )}
      </div>

      {canTriage && selected.size > 0 && (
        <div className="mb-3 flex flex-wrap items-center gap-2 rounded-md bg-indigo-50 p-2 text-sm dark:bg-indigo-950">
          <span>{selected.size} selected</span>
          <label>
            <span className="sr-only">New status</span>
            <select className={inputClass} value={bulkStatus} onChange={(e) => setBulkStatus(e.target.value as TriageStatus)}>
              {STATUSES.map((s) => (
                <option key={s} value={s}>
                  {label(s)}
                </option>
              ))}
            </select>
          </label>
          <Button variant="primary" disabled={bulk.isPending} onClick={() => bulk.mutate({ ids: [...selected], status: bulkStatus }, { onSuccess: () => setSelected(new Set()) })}>
            Apply
          </Button>
          {bulk.error && <ErrorMessage error={bulk.error} />}
        </div>
      )}

      {q.isPending ? (
        <Skeleton rows={8} />
      ) : q.error ? (
        <ErrorMessage error={q.error} />
      ) : items.length === 0 ? (
        <EmptyState title="No findings match">Try removing a filter.</EmptyState>
      ) : (
        <div className="rounded-lg border border-slate-200 dark:border-slate-800" role="table" aria-label="Findings" aria-rowcount={items.length + 1}>
          <div role="row" className="grid grid-cols-[2rem_5.5rem_1fr_8rem] gap-2 border-b border-slate-200 bg-slate-50 px-3 py-2 text-sm font-semibold md:grid-cols-[2rem_5.5rem_1fr_14rem_8rem] dark:border-slate-800 dark:bg-slate-900">
            <span role="columnheader">
              {canTriage && (
                <input
                  type="checkbox"
                  aria-label="Select all on this page"
                  checked={allSelected}
                  onChange={() => setSelected(allSelected ? new Set() : new Set(items.map((i) => i.id)))}
                />
              )}
            </span>
            <span role="columnheader">Severity</span>
            <span role="columnheader">Finding</span>
            <span role="columnheader" className="hidden md:block">
              Repository
            </span>
            <span role="columnheader">Status</span>
          </div>
          {/* Virtualised: only visible rows are in the DOM, so 10k rows scroll smoothly. */}
          <div ref={parentRef} className="max-h-[70vh] overflow-auto">
            <div style={{ height: virt.getTotalSize(), position: 'relative' }}>
              {virt.getVirtualItems().map((v) => {
                const it = items[v.index]!
                return (
                  <div
                    key={it.id}
                    role="row"
                    aria-rowindex={v.index + 2}
                    className="absolute inset-x-0 grid grid-cols-[2rem_5.5rem_1fr_8rem] items-center gap-2 border-b border-slate-100 px-3 text-sm md:grid-cols-[2rem_5.5rem_1fr_14rem_8rem] dark:border-slate-800"
                    style={{ height: ROW_HEIGHT, transform: `translateY(${v.start}px)` }}
                  >
                    <span role="cell">
                      {canTriage && (
                        <input
                          type="checkbox"
                          aria-label={`Select ${it.title}`}
                          checked={selected.has(it.id)}
                          onChange={() =>
                            setSelected((s) => {
                              const n = new Set(s)
                              if (n.has(it.id)) n.delete(it.id)
                              else n.add(it.id)
                              return n
                            })
                          }
                        />
                      )}
                    </span>
                    <span role="cell">
                      <SeverityBadge severity={it.severity} />
                    </span>
                    <span role="cell" className="min-w-0 truncate">
                      <Link to={`/findings/${it.id}`} className="font-medium hover:underline">
                        {it.title}
                      </Link>{' '}
                      <span className="font-mono text-xs text-slate-500">
                        {it.file}
                        {it.line ? `:${it.line}` : ''}
                      </span>
                    </span>
                    <span role="cell" className="hidden truncate text-slate-600 md:block dark:text-slate-400">
                      {it.repository}
                    </span>
                    <span role="cell">
                      <StatusBadge status={it.status} />
                    </span>
                  </div>
                )
              })}
            </div>
          </div>
        </div>
      )}
      {q.data && q.data.total > PAGE && (
        <div className="mt-3 flex items-center justify-end gap-2 text-sm">
          <span className="text-slate-500">
            {f.offset + 1}–{Math.min(f.offset + PAGE, q.data.total)} of {q.data.total}
          </span>
          <Button disabled={f.offset === 0} onClick={() => set({ offset: Math.max(0, f.offset - PAGE) })}>
            Previous
          </Button>
          <Button disabled={f.offset + PAGE >= q.data.total} onClick={() => set({ offset: f.offset + PAGE })}>
            Next
          </Button>
        </div>
      )}
    </>
  )
}
