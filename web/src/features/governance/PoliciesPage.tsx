import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, ApiError } from '@/api/client'
import { Button, Card, ErrorMessage, inputClass, PageHeader, Skeleton } from '@/components/ui'
import { canAct, useMe } from '@/features/auth/useMe'

type Policy = { name: string; source: string; enabled: boolean }
type PolicyList = { builtin_enabled: boolean; builtin: { name: string; source: string }[]; items: Policy[] }
export type PolicyError = { file: string; line: number; col: number; message: string }
type Decision = { allow: boolean; violations: { policy: string; message: string }[] }

const starter = `package cerberus.team

import rego.v1

# Block merges to main while a critical finding is open.
deny contains msg if {
	input.branch == "main"
	some f in input.findings
	f.severity == "critical"
	msg := sprintf("critical %s in %s", [f.rule_id, f.file])
}
`
const sampleInput = JSON.stringify(
  { branch: 'main', pr: { number: 1 }, findings: [{ scanner: 'sast', rule_id: 'js.sql-injection', severity: 'critical', file: 'a.js', is_new: true, status: 'open' }] },
  null,
  2,
)

/** errorsOf pulls positioned compile errors out of a 422 response. */
export function errorsOf(e: unknown): PolicyError[] {
  const body = e instanceof ApiError ? (e.problem as unknown) : undefined
  if (body && typeof body === 'object' && 'errors' in body) {
    const errs = (body as { errors: unknown }).errors
    if (Array.isArray(errs)) return errs as PolicyError[]
  }
  return []
}

export default function PoliciesPage() {
  const qc = useQueryClient()
  const me = useMe()
  const canEdit = canAct(me.data, 'admin')
  const list = useQuery({ queryKey: ['policies'], queryFn: ({ signal }) => api.get<PolicyList>('/v1/policies', signal) })
  const [name, setName] = useState('team.rego')
  const [source, setSource] = useState(starter)
  const [input, setInput] = useState(sampleInput)
  const [inputErr, setInputErr] = useState('')

  const evaluate = useMutation({
    mutationFn: () => {
      let parsed: unknown
      try {
        parsed = JSON.parse(input)
        setInputErr('')
      } catch {
        setInputErr('Input is not valid JSON')
        throw new Error('invalid input')
      }
      return api.post<Decision>('/v1/policies/evaluate', { source, input: parsed })
    },
  })
  const save = useMutation({
    mutationFn: () => api.put<void>(`/v1/policies/${encodeURIComponent(name)}`, { source, enabled: true }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['policies'] }),
  })
  const remove = useMutation({
    mutationFn: (n: string) => api.del<void>(`/v1/policies/${encodeURIComponent(n)}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['policies'] }),
  })
  const toggleBuiltin = useMutation({
    mutationFn: (on: boolean) => api.put<void>('/v1/policy-settings', { builtin_enabled: on }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['policies'] }),
  })
  const compileErrors = [...errorsOf(evaluate.error), ...errorsOf(save.error)]

  return (
    <>
      <PageHeader title="Policies" />
      {list.isPending ? (
        <Skeleton rows={3} />
      ) : list.isError ? (
        <ErrorMessage error={list.error} />
      ) : (
        <Card title="Active policies" className="mb-4">
          <label className="mb-2 flex items-center gap-2 text-sm">
            <input
              type="checkbox"
              checked={list.data.builtin_enabled}
              disabled={!canEdit}
              onChange={(e) => toggleBuiltin.mutate(e.target.checked)}
            />
            Built-in policies ({list.data.builtin.map((b) => b.name).join(', ')})
          </label>
          <ul className="text-sm">
            {list.data.items.map((p) => (
              <li key={p.name} className="flex items-center gap-2 py-1">
                <button className="font-mono underline" onClick={() => (setName(p.name), setSource(p.source))}>
                  {p.name}
                </button>
                {canEdit && (
                  <Button variant="ghost" onClick={() => remove.mutate(p.name)}>
                    Delete
                  </Button>
                )}
              </li>
            ))}
          </ul>
        </Card>
      )}
      <div className="grid gap-4 lg:grid-cols-2">
        <Card title="Editor">
          <label className="text-sm">
            File name
            <input className={inputClass} value={name} onChange={(e) => setName(e.target.value)} />
          </label>
          <label className="mt-2 block text-sm">
            Rego
            <textarea
              className={`${inputClass} h-72 font-mono text-xs`}
              spellCheck={false}
              value={source}
              onChange={(e) => setSource(e.target.value)}
            />
          </label>
          {compileErrors.length > 0 && (
            <ul role="alert" className="mt-2 text-sm text-red-600">
              {compileErrors.map((e, i) => (
                <li key={i}>
                  Line {e.line}:{e.col} — {e.message}
                </li>
              ))}
            </ul>
          )}
          <div className="mt-2 flex gap-2">
            <Button onClick={() => evaluate.mutate()}>Evaluate</Button>
            {canEdit && (
              <Button variant="primary" onClick={() => save.mutate()}>
                Save
              </Button>
            )}
          </div>
          {save.isSuccess && <p className="mt-2 text-sm text-green-700">Saved.</p>}
        </Card>
        <Card title="Sample input">
          <textarea
            aria-label="Sample input"
            className={`${inputClass} h-48 font-mono text-xs`}
            spellCheck={false}
            value={input}
            onChange={(e) => setInput(e.target.value)}
          />
          {inputErr && <p className="text-sm text-red-600">{inputErr}</p>}
          {evaluate.data && (
            <div className="mt-2 text-sm" aria-label="Decision">
              <p className={evaluate.data.allow ? 'text-green-700' : 'font-medium text-red-600'}>
                {evaluate.data.allow ? 'Allowed' : `Denied (${evaluate.data.violations.length})`}
              </p>
              <ul className="list-disc pl-5">
                {evaluate.data.violations.map((v, i) => (
                  <li key={i}>{v.message}</li>
                ))}
              </ul>
            </div>
          )}
        </Card>
      </div>
    </>
  )
}
