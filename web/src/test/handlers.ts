import { http, HttpResponse } from 'msw'
import type { Finding } from '@/api/client'
import { finding, me, overview, repos, trend } from './fixtures'

export const db = {
  findings: [] as Finding[],
  lastFindingsQuery: '' as string,
  triaged: [] as { id: string; status: string; comment: string }[],
  csrfHeaders: [] as (string | null)[],
}

export function resetDB() {
  db.findings = [
    finding({ id: 'f1', title: 'AWS access key' }),
    finding({ id: 'f2', title: 'GitHub token', severity: 'high', rule_id: 'github-pat' }),
    finding({ id: 'f3', scanner: 'sast', title: '<script>alert(1)</script>', severity: 'medium', snippet: '<img src=x onerror=alert(1)>' }),
  ]
  db.lastFindingsQuery = ''
  db.triaged = []
  db.csrfHeaders = []
}

export const handlers = [
  http.get('/v1/me', () => HttpResponse.json(me)),
  http.get('/v1/dashboard/overview', () => HttpResponse.json(overview)),
  http.get('/v1/dashboard/trend', () => HttpResponse.json({ items: trend })),
  http.get('/v1/dashboard/repositories', () => HttpResponse.json({ items: repos })),
  http.get('/v1/findings', ({ request }) => {
    const u = new URL(request.url)
    db.lastFindingsQuery = u.search
    const sev = u.searchParams.get('severity')?.split(',')
    const items = db.findings.filter((f) => !sev || sev.includes(f.severity))
    return HttpResponse.json({ items, total: items.length, limit: 200, offset: 0 })
  }),
  http.get('/v1/findings/:id', ({ params }) => {
    const f = db.findings.find((x) => x.id === params.id)
    return f ? HttpResponse.json(f) : HttpResponse.json({ type: 'about:blank', title: 'Not Found', status: 404 }, { status: 404 })
  }),
  http.get('/v1/findings/:id/events', () => HttpResponse.json({ items: [] })),
  http.post('/v1/findings/:id/explain', () =>
    HttpResponse.json({
      summary: '<b>User input</b> reaches the query.',
      impact: 'Read any row.',
      exploitability: 'high',
      fix_steps: ['Use placeholders.'],
      model: 'ollama/test',
      cached: false,
    }),
  ),
  http.get('/v1/findings/:id/fix', ({ params }) =>
    params.id === 'f3'
      ? HttpResponse.json({ title: 'fix(go.weak-hash): use sha256', description: 'Replaces MD5.', files: ['a.go'], diff: '--- a/a.go\n+++ b/a.go\n-md5.Sum(b)\n+sha256.Sum(b)\n' })
      : HttpResponse.json({ title: 'No automatic fix' }, { status: 422 }),
  ),
  http.post('/v1/findings/:id/fix', () => HttpResponse.json({ number: 42, url: 'https://github.com/acme/app/pull/42' }, { status: 201 })),
  http.patch('/v1/findings/:id', async ({ params, request }) => {
    db.csrfHeaders.push(request.headers.get('X-Requested-By'))
    const body = (await request.json()) as { status: string; comment: string }
    db.triaged.push({ id: String(params.id), ...body })
    const f = db.findings.find((x) => x.id === params.id)!
    f.status = body.status as Finding['status']
    return HttpResponse.json(f)
  }),
  http.post('/v1/findings/bulk', async ({ request }) => {
    db.csrfHeaders.push(request.headers.get('X-Requested-By'))
    const body = (await request.json()) as { ids: string[]; status: string }
    for (const id of body.ids) db.triaged.push({ id, status: body.status, comment: '' })
    return HttpResponse.json({ updated: body.ids.length })
  }),
]
