import { useQuery } from '@tanstack/react-query'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { Link, useParams } from 'react-router-dom'
import { api, ApiError, STATUSES, type Finding, type FindingEvent, type Items } from '@/api/client'
import { Button, Card, ErrorMessage, inputClass, PageHeader, SeverityBadge, Skeleton, StatusBadge } from '@/components/ui'
import { canAct, useMe } from '@/features/auth/useMe'
import { label, timeAgo } from '@/lib/format'
import { useTriage } from './hooks'

/**
 * CodeSnippet renders untrusted code as text with line numbers. React escapes
 * it; there is deliberately no HTML highlighting step that could inject markup.
 */
export function CodeSnippet({ code, firstLine }: { code: string; firstLine: number }) {
  const lines = code.replace(/\n$/, '').split('\n')
  return (
    <pre className="overflow-x-auto rounded-md bg-slate-950 p-3 text-sm leading-6 text-slate-100" aria-label="Code snippet">
      <code>
        {lines.map((l, i) => (
          <span key={i} className="block">
            <span aria-hidden className="mr-4 inline-block w-10 text-right text-slate-500 select-none">
              {firstLine + i}
            </span>
            {l}
          </span>
        ))}
      </code>
    </pre>
  )
}

export function cweURL(cwe: string): string | null {
  const m = /^CWE-(\d+)$/i.exec(cwe.trim())
  return m ? `https://cwe.mitre.org/data/definitions/${m[1]}.html` : null
}

export const triageSchema = z.object({
  status: z.enum(STATUSES as unknown as [string, ...string[]]),
  comment: z.string().max(2000, 'At most 2000 characters'),
})
type TriageForm = z.infer<typeof triageSchema>

function TriagePanel({ finding }: { finding: Finding }) {
  const triage = useTriage(finding.id)
  const form = useForm<TriageForm>({ resolver: zodResolver(triageSchema), defaultValues: { status: finding.status, comment: '' } })
  const onSubmit = form.handleSubmit((v) =>
    triage.mutate(v as Parameters<typeof triage.mutate>[0], {
      onSuccess: () => form.reset({ status: v.status, comment: '' }),
      onError: (e) => {
        if (e instanceof ApiError) for (const [k, msg] of Object.entries(e.fieldErrors())) form.setError(k as keyof TriageForm, { message: msg })
      },
    }),
  )
  return (
    <form onSubmit={onSubmit} className="space-y-3" noValidate>
      <label className="block text-sm">
        Status
        <select className={`${inputClass} mt-1 block w-full`} {...form.register('status')}>
          {STATUSES.map((s) => (
            <option key={s} value={s}>
              {label(s)}
            </option>
          ))}
        </select>
      </label>
      <label className="block text-sm">
        Comment
        <textarea
          rows={3}
          className={`${inputClass} mt-1 block w-full`}
          placeholder="Why? (e.g. test fixture, not reachable)"
          aria-invalid={!!form.formState.errors.comment}
          {...form.register('comment')}
        />
      </label>
      {form.formState.errors.comment && <p className="text-sm text-red-700">{form.formState.errors.comment.message}</p>}
      {triage.error && !(triage.error instanceof ApiError && triage.error.problem?.errors) && <ErrorMessage error={triage.error} />}
      <Button type="submit" variant="primary" disabled={triage.isPending}>
        {triage.isPending ? 'Saving…' : 'Save'}
      </Button>
      <p className="text-xs text-slate-500">The status follows this issue into future scans of the repository.</p>
    </form>
  )
}

export default function FindingDetailPage() {
  const { id = '' } = useParams()
  const me = useMe().data
  const f = useQuery({ queryKey: ['finding', id], queryFn: ({ signal }) => api.get<Finding>(`/v1/findings/${id}`, signal) })
  const events = useQuery({
    queryKey: ['finding-events', id],
    queryFn: ({ signal }) => api.get<Items<FindingEvent>>(`/v1/findings/${id}/events`, signal),
  })
  if (f.isPending) return <Skeleton rows={8} />
  if (f.error) return <ErrorMessage error={f.error} />
  const x = f.data
  const cwe = cweURL(x.cwe)

  return (
    <>
      <PageHeader title={x.title}>
        <SeverityBadge severity={x.severity} />
        <StatusBadge status={x.status} />
      </PageHeader>
      <div className="grid gap-4 lg:grid-cols-[1fr_20rem]">
        <div className="min-w-0 space-y-4">
          <Card>
            <p className="mb-2 font-mono text-sm">
              <span className="text-slate-500">{x.repository}/</span>
              {x.file}
              {x.line ? `:${x.line}` : ''}
            </p>
            {x.snippet ? <CodeSnippet code={x.snippet} firstLine={Math.max(1, x.line)} /> : <p className="text-sm text-slate-500">No snippet.</p>}
            {x.message && <p className="mt-3 text-sm whitespace-pre-wrap">{x.message}</p>}
          </Card>
          {x.remediation && (
            <Card title="How to fix">
              <p className="text-sm whitespace-pre-wrap">{x.remediation}</p>
            </Card>
          )}
          <Card title="History">
            {events.isPending ? (
              <Skeleton rows={2} />
            ) : events.data?.items.length ? (
              <ol className="space-y-2 text-sm">
                {events.data.items.map((e, i) => (
                  <li key={i} className="border-l-2 border-slate-300 pl-3 dark:border-slate-700">
                    <span className="font-medium">{e.actor || 'API key'}</span> changed {label(e.from)} → <strong>{label(e.to)}</strong>{' '}
                    <span className="text-slate-500">{timeAgo(e.created_at)}</span>
                    {e.comment && <p className="text-slate-600 dark:text-slate-400">{e.comment}</p>}
                  </li>
                ))}
              </ol>
            ) : (
              <p className="text-sm text-slate-500">No status changes yet.</p>
            )}
          </Card>
        </div>
        <div className="space-y-4">
          <Card title="Details">
            <dl className="grid grid-cols-[6rem_1fr] gap-y-1 text-sm">
              <dt className="text-slate-500">Rule</dt>
              <dd className="font-mono break-all">{x.rule_id}</dd>
              <dt className="text-slate-500">Scanner</dt>
              <dd>{x.scanner}</dd>
              {x.cwe && (
                <>
                  <dt className="text-slate-500">CWE</dt>
                  <dd>
                    {cwe ? (
                      <a className="text-indigo-700 hover:underline dark:text-indigo-300" href={cwe} target="_blank" rel="noreferrer noopener">
                        {x.cwe}
                      </a>
                    ) : (
                      x.cwe
                    )}
                  </dd>
                </>
              )}
              <dt className="text-slate-500">First seen</dt>
              <dd>{timeAgo(x.created_at)}</dd>
              <dt className="text-slate-500">Scan</dt>
              <dd>
                <Link className="text-indigo-700 hover:underline dark:text-indigo-300" to={`/scans/${x.scan_id}`}>
                  View scan
                </Link>
              </dd>
            </dl>
          </Card>
          {canAct(me, 'member') && (
            <Card title="Triage">
              <TriagePanel finding={x} />
            </Card>
          )}
        </div>
      </div>
    </>
  )
}
