import { useEffect } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useForm } from 'react-hook-form'
import { zodResolver } from '@hookform/resolvers/zod'
import { z } from 'zod'
import { api, ApiError, SEVERITIES, type NotificationSettings } from '@/api/client'
import { Button, Card, ErrorMessage, inputClass, PageHeader, Skeleton } from '@/components/ui'

export const notificationsSchema = z.object({
  enabled: z.boolean(),
  min_severity: z.enum(['critical', 'high', 'medium', 'low', 'info']),
  slack_webhook: z.union([z.literal(''), z.string().startsWith('https://hooks.slack.com/', 'Must be a Slack incoming webhook URL')]),
  email_to: z.string().refine(
    (s) =>
      s
        .split(/[\s,]+/)
        .filter(Boolean)
        .every((e) => /^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e)),
    'One or more addresses are invalid',
  ),
})
type Form = z.infer<typeof notificationsSchema>

export default function NotificationsPage() {
  const qc = useQueryClient()
  const q = useQuery({ queryKey: ['notifications'], queryFn: ({ signal }) => api.get<NotificationSettings>('/v1/settings/notifications', signal) })
  const form = useForm<Form>({ resolver: zodResolver(notificationsSchema) })
  useEffect(() => {
    if (q.data) form.reset({ enabled: q.data.enabled, min_severity: q.data.min_severity, slack_webhook: '', email_to: q.data.email_to.join(', ') })
  }, [q.data, form])
  const save = useMutation({
    mutationFn: (v: Form) =>
      api.put<void>('/v1/settings/notifications', {
        enabled: v.enabled,
        min_severity: v.min_severity,
        email_to: v.email_to.split(/[\s,]+/).filter(Boolean),
        // Empty field = keep the stored webhook (it is write-only and never shown).
        ...(v.slack_webhook ? { slack_webhook: v.slack_webhook } : {}),
      }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['notifications'] }),
    onError: (e) => {
      if (e instanceof ApiError) for (const [k, m] of Object.entries(e.fieldErrors())) form.setError(k as keyof Form, { message: m })
    },
  })
  const removeSlack = useMutation({
    mutationFn: () => api.put<void>('/v1/settings/notifications', { ...q.data, slack_webhook: '' }),
    onSuccess: () => qc.invalidateQueries({ queryKey: ['notifications'] }),
  })
  if (q.isPending) return <Skeleton />
  if (q.error) return <ErrorMessage error={q.error} />
  const err = form.formState.errors

  return (
    <>
      <PageHeader title="Notifications" />
      <Card>
        <form onSubmit={form.handleSubmit((v) => save.mutate(v))} className="max-w-lg space-y-4" noValidate>
          <label className="flex items-center gap-2 text-sm">
            <input type="checkbox" {...form.register('enabled')} /> Alert when a scan fails policy
          </label>
          <label className="block text-sm">
            Minimum severity
            <select className={`${inputClass} mt-1 block`} {...form.register('min_severity')}>
              {SEVERITIES.map((s) => (
                <option key={s}>{s}</option>
              ))}
            </select>
          </label>
          <label className="block text-sm">
            Slack incoming webhook {q.data.slack_configured && <span className="text-green-700">(configured)</span>}
            <input
              type="url"
              autoComplete="off"
              className={`${inputClass} mt-1 block w-full`}
              placeholder={q.data.slack_configured ? 'Leave empty to keep the current webhook' : 'https://hooks.slack.com/services/…'}
              aria-invalid={!!err.slack_webhook}
              {...form.register('slack_webhook')}
            />
            {err.slack_webhook && <span className="text-red-700">{err.slack_webhook.message}</span>}
          </label>
          {q.data.slack_configured && (
            <Button variant="ghost" onClick={() => removeSlack.mutate()}>
              Remove Slack webhook
            </Button>
          )}
          <label className="block text-sm">
            Email recipients (comma separated)
            <input className={`${inputClass} mt-1 block w-full`} aria-invalid={!!err.email_to} {...form.register('email_to')} />
            {err.email_to && <span className="text-red-700">{err.email_to.message}</span>}
          </label>
          {save.error && !(save.error instanceof ApiError && save.error.problem?.errors) && <ErrorMessage error={save.error} />}
          {save.isSuccess && <p role="status" className="text-sm text-green-700">Saved.</p>}
          <Button type="submit" variant="primary" disabled={save.isPending}>
            Save
          </Button>
        </form>
      </Card>
    </>
  )
}
