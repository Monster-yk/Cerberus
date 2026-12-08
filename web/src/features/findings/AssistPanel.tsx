import { useMutation, useQuery } from '@tanstack/react-query'
import { api, ApiError, type Explanation, type Finding, type FixPreview } from '@/api/client'
import { Button, Card, ErrorMessage } from '@/components/ui'
import { canAct, useMe } from '@/features/auth/useMe'

/**
 * ExplainCard asks the configured model to explain a finding. The answer is
 * rendered as plain text (never HTML): model output is untrusted.
 */
export function ExplainCard({ finding }: { finding: Finding }) {
  const me = useMe().data
  const explain = useMutation({
    mutationFn: () => api.post<Explanation>(`/v1/findings/${finding.id}/explain`, {}),
  })
  if (finding.scanner === 'secrets' || !canAct(me, 'member')) return null
  const e = explain.data
  const unavailable = explain.error instanceof ApiError && explain.error.status === 503
  return (
    <Card title="AI explanation">
      {!e && !unavailable && (
        <div className="space-y-2">
          <p className="text-sm text-slate-500">
            Sends a redacted copy of this finding to the configured model. Secrets, e-mail addresses and private IPs are removed first.
          </p>
          <Button onClick={() => explain.mutate()} disabled={explain.isPending}>
            {explain.isPending ? 'Explaining…' : 'Explain this finding'}
          </Button>
        </div>
      )}
      {unavailable && <p className="text-sm text-slate-500">No language model is configured for this installation.</p>}
      {explain.error && !unavailable && <ErrorMessage error={explain.error} />}
      {e && (
        <div className="space-y-3 text-sm">
          <p>{e.summary}</p>
          <p>
            <strong>Impact:</strong> {e.impact}
          </p>
          <p>
            <strong>Exploitability:</strong> {e.exploitability}
          </p>
          <ol className="list-decimal space-y-1 pl-5">
            {e.fix_steps.map((s, i) => (
              <li key={i}>{s}</li>
            ))}
          </ol>
          {e.false_positive_hint && <p className="text-slate-600 dark:text-slate-400">Could be a false positive if: {e.false_positive_hint}</p>}
          <p className="text-xs text-slate-500">
            {e.model}
            {e.cached ? ' · cached' : ''} · AI output can be wrong; verify before acting.
          </p>
        </div>
      )}
    </Card>
  )
}

/** FixCard previews the automatic fix and opens a pull request for it. */
export function FixCard({ finding }: { finding: Finding }) {
  const me = useMe().data
  const preview = useQuery({
    queryKey: ['fix', finding.id],
    queryFn: ({ signal }) => api.get<FixPreview>(`/v1/findings/${finding.id}/fix`, signal),
    retry: false,
  })
  const open = useMutation({
    mutationFn: () => api.post<{ number: number; url: string }>(`/v1/findings/${finding.id}/fix`, {}),
  })
  if (preview.isPending || preview.error) return null // no fix available: show nothing
  const p = preview.data
  return (
    <Card title="Automatic fix">
      <p className="mb-2 text-sm font-medium">{p.title}</p>
      <p className="mb-2 text-sm whitespace-pre-wrap text-slate-600 dark:text-slate-400">{p.description}</p>
      <pre className="mb-3 overflow-x-auto rounded bg-slate-950 p-3 text-xs text-slate-100" aria-label="Fix diff">
        {p.diff.split('\n').map((l, i) => (
          <div key={i} className={l.startsWith('+') && !l.startsWith('+++') ? 'text-green-400' : l.startsWith('-') && !l.startsWith('---') ? 'text-red-400' : ''}>
            {l}
          </div>
        ))}
      </pre>
      {open.data ? (
        <p className="text-sm">
          Opened{' '}
          <a className="text-blue-700 underline dark:text-blue-400" href={open.data.url} target="_blank" rel="noreferrer noopener">
            pull request #{open.data.number}
          </a>
          .
        </p>
      ) : (
        canAct(me, 'member') && (
          <Button variant="primary" onClick={() => open.mutate()} disabled={open.isPending}>
            {open.isPending ? 'Opening…' : 'Open fix pull request'}
          </Button>
        )
      )}
      {open.error && <ErrorMessage error={open.error} />}
    </Card>
  )
}
