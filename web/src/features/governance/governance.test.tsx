import { screen } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { renderAt } from '@/test/render'
import { ApiError } from '@/api/client'
import RiskPage from './RiskPage'
import PoliciesPage, { errorsOf } from './PoliciesPage'

describe('governance pages', () => {
  it('shows the org score, overdue count and fix-first list', async () => {
    server.use(
      http.get('/v1/risk', () =>
        HttpResponse.json({
          org_score: 91,
          open: 2,
          overdue: 1,
          sla_days: { critical: 7, high: 30, medium: 90, low: 180 },
          repositories: [{ repository_id: 'r1', repository: 'acme/api', score: 91, open: 2, overdue: 1 }],
          fix_first: [{ item: { id: 'f1', title: 'lodash prototype pollution', severity: 'critical' }, score: { total: 95 }, effort: 1, priority: 95 }],
        }),
      ),
    )
    renderAt('/risk', <RiskPage />, '/risk')
    expect(await screen.findByLabelText('Organisation risk score')).toHaveTextContent('91')
    expect(screen.getByRole('link', { name: 'lodash prototype pollution' })).toHaveAttribute('href', '/findings/f1')
    expect(screen.getByText('acme/api')).toBeInTheDocument()
  })

  it('extracts positioned compile errors', () => {
    const e = new ApiError(422, { errors: [{ file: 'a.rego', line: 3, col: 1, message: 'unexpected eof' }] } as never)
    expect(errorsOf(e)).toEqual([{ file: 'a.rego', line: 3, col: 1, message: 'unexpected eof' }])
    expect(errorsOf(new Error('x'))).toEqual([])
  })

  it('evaluates a policy against sample input', async () => {
    server.use(
      http.get('/v1/policies', () => HttpResponse.json({ builtin_enabled: true, builtin: [{ name: 'kev.rego', source: '' }], items: [] })),
      http.post('/v1/policies/evaluate', () => HttpResponse.json({ allow: false, violations: [{ policy: '', message: 'critical js.sql-injection in a.js' }] })),
    )
    renderAt('/policies', <PoliciesPage />, '/policies')
    await userEvent.click(await screen.findByRole('button', { name: 'Evaluate' }))
    expect(await screen.findByText('Denied (1)')).toBeInTheDocument()
    expect(screen.getByText('critical js.sql-injection in a.js')).toBeInTheDocument()
  })
})
