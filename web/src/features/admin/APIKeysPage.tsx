import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { api, type APIKey, type Items } from '@/api/client'
import { Button, Card, EmptyState, ErrorMessage, inputClass, PageHeader, Skeleton } from '@/components/ui'
import { timeAgo } from '@/lib/format'

const schema = z.object({
  name: z.string().trim().min(1, 'Required').max(100),
  scopes: z.array(z.enum(['read', 'write', 'admin'])).min(1, 'Pick at least one scope'),
  expires_in_days: z.coerce.number().int().min(0).max(365),
})
type Form = z.input<typeof schema>

export default function APIKeysPage() {
  const qc = useQueryClient()
  const [secret, setSecret] = useState<string | null>(null)
  const keys = useQuery({ queryKey: ['api-keys'], queryFn: ({ signal }) => api.get<Items<APIKey>>('/v1/api-keys', signal) })
  const form = useForm<Form>({ resolver: zodResolver(schema), defaultValues: { name: '', scopes: ['read'], expires_in_days: 90 } })
  const create = useMutation({
    mutationFn: (v: z.output<typeof schema>) => api.post<APIKey & { key: string }>('/v1/api-keys', v),
    onSuccess: (k) => {
      setSecret(k.key)
      form.reset()
      void qc.invalidateQueries({ queryKey: ['api-keys'] })
    },
  })
  const revoke = useMutation({
    mutationFn: (id: string) => api.del<void>(`/v1/api-keys/${id}`),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['api-keys'] }),
  })
  const err = form.formState.errors

  return (
    <>
      <PageHeader title="API keys" />
      {secret && (
        <div role="alert" className="mb-4 rounded-md border border-amber-400 bg-amber-50 p-3 text-sm dark:bg-amber-950">
          <p className="font-medium">Copy this key now. It will not be shown again.</p>
          <code className="mt-1 block font-mono break-all select-all">{secret}</code>
          <div className="mt-2 flex gap-2">
            <Button onClick={() => void navigator.clipboard?.writeText(secret)}>Copy</Button>
            <Button variant="ghost" onClick={() => setSecret(null)}>
              Done
            </Button>
          </div>
        </div>
      )}
      <Card title="New key" className="mb-4">
        <form onSubmit={form.handleSubmit((v) => create.mutate(schema.parse(v)))} className="flex flex-wrap items-end gap-3" noValidate>
          <label className="text-sm">
            Name
            <input className={`${inputClass} mt-1 block`} aria-invalid={!!err.name} {...form.register('name')} />
            {err.name && <span className="text-red-700">{err.name.message}</span>}
          </label>
          <fieldset className="text-sm">
            <legend>Scopes</legend>
            <div className="mt-1 flex gap-2">
              {(['read', 'write', 'admin'] as const).map((s) => (
                <label key={s} className="flex items-center gap-1">
                  <input type="checkbox" value={s} {...form.register('scopes')} /> {s}
                </label>
              ))}
            </div>
            {err.scopes && <span className="text-red-700">{err.scopes.message}</span>}
          </fieldset>
          <label className="text-sm">
            Expires in (days, 0 = never)
            <input type="number" min={0} max={365} className={`${inputClass} mt-1 block w-28`} {...form.register('expires_in_days')} />
          </label>
          <Button type="submit" variant="primary" disabled={create.isPending}>
            Create
          </Button>
        </form>
        {create.error && <ErrorMessage error={create.error} />}
      </Card>
      {keys.isPending ? (
        <Skeleton />
      ) : keys.error ? (
        <ErrorMessage error={keys.error} />
      ) : keys.data.items.length === 0 ? (
        <EmptyState title="No API keys">Create one for the CLI or CI.</EmptyState>
      ) : (
        <div className="overflow-x-auto rounded-lg border border-slate-200 dark:border-slate-800">
          <table className="w-full text-left text-sm">
            <thead className="bg-slate-50 dark:bg-slate-900">
              <tr>
                {['Name', 'Key', 'Scopes', 'Last used', 'Expires', ''].map((h, i) => (
                  <th key={i} scope="col" className="px-3 py-2">
                    {h || <span className="sr-only">Actions</span>}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {keys.data.items.map((k) => (
                <tr key={k.id} className="border-t border-slate-200 dark:border-slate-800">
                  <td className="px-3 py-2">{k.name}</td>
                  <td className="px-3 py-2 font-mono">{k.prefix}…</td>
                  <td className="px-3 py-2">{k.scopes.join(', ')}</td>
                  <td className="px-3 py-2">{k.last_used_at ? timeAgo(k.last_used_at) : 'never'}</td>
                  <td className="px-3 py-2">{k.expires_at ? new Date(k.expires_at).toLocaleDateString() : 'never'}</td>
                  <td className="px-3 py-2 text-right">
                    {k.revoked_at ? (
                      <span className="text-slate-500">revoked</span>
                    ) : (
                      <Button variant="danger" disabled={revoke.isPending} onClick={() => confirm(`Revoke "${k.name}"?`) && revoke.mutate(k.id)}>
                        Revoke
                      </Button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </>
  )
}
