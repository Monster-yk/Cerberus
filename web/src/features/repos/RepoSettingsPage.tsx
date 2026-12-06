import { useEffect } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { useParams } from 'react-router-dom'
import { api, ApiError, type RepoSettings } from '@/api/client'
import { Button, Card, ErrorMessage, inputClass, PageHeader, Skeleton } from '@/components/ui'
import { canAct, useMe } from '@/features/auth/useMe'

const scanners = ['secrets', 'deps', 'sast', 'iac', 'container'] as const

export const repoSettingsSchema = z.object({
  fail_on: z.enum(['critical', 'high', 'medium', 'low', 'info', 'never']),
  enabled_scanners: z.array(z.enum(scanners)),
  ignored_paths: z
    .string()
    .refine((s) => s.split('\n').filter(Boolean).length <= 100, 'At most 100 patterns')
    .refine((s) => s.split('\n').every((l) => !l.includes('..') && !l.startsWith('/')), 'Patterns must be relative and must not contain ..'),
})
type Form = z.infer<typeof repoSettingsSchema>

export default function RepoSettingsPage() {
  const { id = '' } = useParams()
  const me = useMe().data
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['repo-settings', id], queryFn: ({ signal }) => api.get<RepoSettings>(`/v1/repositories/${id}/settings`, signal) })
  const form = useForm<Form>({ resolver: zodResolver(repoSettingsSchema) })
  useEffect(() => {
    if (q.data)
      form.reset({
        fail_on: q.data.fail_on,
        enabled_scanners: q.data.enabled_scanners.filter((s): s is (typeof scanners)[number] => (scanners as readonly string[]).includes(s)),
        ignored_paths: q.data.ignored_paths.join('\n'),
      })
  }, [q.data, form])
  const save = useMutation({
    mutationFn: (v: Form) =>
      api.put<void>(`/v1/repositories/${id}/settings`, {
        fail_on: v.fail_on,
        enabled_scanners: v.enabled_scanners,
        ignored_paths: v.ignored_paths.split('\n').map((s) => s.trim()).filter(Boolean),
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['repo-settings', id] }),
    onError: (e) => {
      if (e instanceof ApiError) for (const [k, m] of Object.entries(e.fieldErrors())) form.setError(k as keyof Form, { message: m })
    },
  })
  if (q.isPending) return <Skeleton />
  if (q.error) return <ErrorMessage error={q.error} />
  const readOnly = !canAct(me, 'admin')
  const err = form.formState.errors

  return (
    <>
      <PageHeader title="Repository settings" />
      <Card>
        <form onSubmit={form.handleSubmit((v) => save.mutate(v))} className="max-w-lg space-y-4" noValidate>
          <fieldset disabled={readOnly} className="space-y-4">
            <label className="block text-sm">
              Fail the check on
              <select className={`${inputClass} mt-1 block`} {...form.register('fail_on')}>
                {['critical', 'high', 'medium', 'low', 'info', 'never'].map((s) => (
                  <option key={s} value={s}>
                    {s === 'never' ? 'never (report only)' : `${s} and above`}
                  </option>
                ))}
              </select>
              {err.fail_on && <span className="text-red-700">{err.fail_on.message}</span>}
            </label>
            <fieldset>
              <legend className="text-sm">Scanners (none selected = all)</legend>
              <div className="mt-1 flex flex-wrap gap-3">
                {scanners.map((s) => (
                  <label key={s} className="flex items-center gap-1 text-sm">
                    <input type="checkbox" value={s} {...form.register('enabled_scanners')} /> {s}
                  </label>
                ))}
              </div>
            </fieldset>
            <label className="block text-sm">
              Ignored paths (one gitignore-style pattern per line)
              <textarea rows={5} className={`${inputClass} mt-1 block w-full font-mono`} aria-invalid={!!err.ignored_paths} {...form.register('ignored_paths')} />
              {err.ignored_paths && <span className="text-red-700">{err.ignored_paths.message}</span>}
            </label>
          </fieldset>
          {save.error && !(save.error instanceof ApiError && save.error.problem?.errors) && <ErrorMessage error={save.error} />}
          {save.isSuccess && <p role="status" className="text-sm text-green-700">Saved. The next scan uses these settings.</p>}
          {!readOnly && (
            <Button type="submit" variant="primary" disabled={save.isPending}>
              Save
            </Button>
          )}
          <p className="text-xs text-slate-500">A .cerberus.yml in the repository overrides scanners and adds ignore patterns.</p>
        </form>
      </Card>
    </>
  )
}
