import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { api, type Items } from '@/api/client'
import { Button, Card, ErrorMessage, inputClass, PageHeader, Skeleton } from '@/components/ui'
import { canAct, useMe } from '@/features/auth/useMe'

type Member = { user_id: string; login: string; name: string; role: string }
type Invitation = { id: string; github_login: string; role: string; accepted_at: string | null }
const roles = ['viewer', 'member', 'admin', 'owner']

export default function MembersPage() {
  const qc = useQueryClient()
  const me = useMe()
  const isAdmin = canAct(me.data, 'admin')
  const members = useQuery({ queryKey: ['members'], queryFn: ({ signal }) => api.get<Items<Member>>('/v1/members', signal) })
  const invites = useQuery({ queryKey: ['invitations'], queryFn: ({ signal }) => api.get<Items<Invitation>>('/v1/invitations', signal) })
  const [login, setLogin] = useState('')
  const [role, setRole] = useState('member')
  const refresh = () => {
    void qc.invalidateQueries({ queryKey: ['members'] })
    void qc.invalidateQueries({ queryKey: ['invitations'] })
  }
  const invite = useMutation({ mutationFn: () => api.post('/v1/invitations', { github_login: login, role }), onSuccess: () => (setLogin(''), refresh()) })
  const setMemberRole = useMutation({ mutationFn: (v: { id: string; role: string }) => api.patch(`/v1/members/${v.id}`, { role: v.role }), onSuccess: refresh })
  const removeMember = useMutation({ mutationFn: (id: string) => api.del(`/v1/members/${id}`), onSuccess: refresh })
  const revoke = useMutation({ mutationFn: (id: string) => api.del(`/v1/invitations/${id}`), onSuccess: refresh })
  const error = invite.error ?? setMemberRole.error ?? removeMember.error ?? revoke.error

  return (
    <>
      <PageHeader title="Members" />
      {error && <ErrorMessage error={error} />}
      <Card title="People" className="mb-4">
        {members.isPending ? (
          <Skeleton rows={3} />
        ) : (
          <ul className="divide-y divide-slate-200 text-sm dark:divide-slate-800">
            {members.data?.items.map((m) => (
              <li key={m.user_id} className="flex items-center gap-2 py-2">
                <span className="flex-1">
                  {m.login} <span className="text-slate-500">{m.name}</span>
                </span>
                <select
                  aria-label={`Role of ${m.login}`}
                  className={inputClass + ' w-32'}
                  value={m.role}
                  disabled={!isAdmin}
                  onChange={(e) => setMemberRole.mutate({ id: m.user_id, role: e.target.value })}
                >
                  {roles.map((r) => (
                    <option key={r}>{r}</option>
                  ))}
                </select>
                {isAdmin && (
                  <Button variant="ghost" onClick={() => removeMember.mutate(m.user_id)}>
                    Remove
                  </Button>
                )}
              </li>
            ))}
          </ul>
        )}
      </Card>
      <Card title="Invitations">
        {isAdmin && (
          <form
            className="mb-3 flex gap-2"
            onSubmit={(e) => {
              e.preventDefault()
              invite.mutate()
            }}
          >
            <input aria-label="GitHub username" placeholder="GitHub username" className={inputClass} value={login} onChange={(e) => setLogin(e.target.value)} />
            <select aria-label="Role" className={inputClass + ' w-32'} value={role} onChange={(e) => setRole(e.target.value)}>
              {roles.slice(0, 3).map((r) => (
                <option key={r}>{r}</option>
              ))}
            </select>
            <Button variant="primary" type="submit">
              Invite
            </Button>
          </form>
        )}
        <ul className="text-sm">
          {invites.data?.items.map((i) => (
            <li key={i.id} className="flex items-center gap-2 py-1">
              <span className="flex-1">
                {i.github_login} · {i.role} · {i.accepted_at ? 'joined' : 'pending'}
              </span>
              {isAdmin && !i.accepted_at && (
                <Button variant="ghost" onClick={() => revoke.mutate(i.id)}>
                  Revoke
                </Button>
              )}
            </li>
          ))}
        </ul>
      </Card>
    </>
  )
}
