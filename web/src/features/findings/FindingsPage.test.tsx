import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { http, HttpResponse } from 'msw'
import { db } from '@/test/handlers'
import { me } from '@/test/fixtures'
import { renderAt } from '@/test/render'
import { server } from '@/test/server'
import FindingsPage from './FindingsPage'

// The virtualiser sizes its window from clientHeight, which jsdom reports as 0.
beforeEach(() => {
  Object.defineProperty(HTMLElement.prototype, 'clientHeight', { configurable: true, get: () => 800 })
  Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => 1000 })
})
afterEach(() => {
  delete (HTMLElement.prototype as unknown as Record<string, unknown>).clientHeight
  delete (HTMLElement.prototype as unknown as Record<string, unknown>).clientWidth
})

describe('findings page', () => {
  it('lists findings and syncs filters to the URL and API', async () => {
    const { router } = renderAt('/findings', <FindingsPage />)
    expect(await screen.findByText('AWS access key')).toBeInTheDocument()
    expect(db.lastFindingsQuery).toContain('status=open')
    await userEvent.click(screen.getByRole('button', { name: 'critical' }))
    await waitFor(() => expect(router.state.location.search).toBe('?severity=critical'))
    await waitFor(() => expect(db.lastFindingsQuery).toContain('severity=critical'))
    expect(screen.queryByText('GitHub token')).not.toBeInTheDocument()
  })

  it('renders attacker-controlled titles as text', async () => {
    renderAt('/findings', <FindingsPage />)
    expect(await screen.findByText('<script>alert(1)</script>')).toBeInTheDocument()
    expect(document.querySelector('script')).toBeNull()
  })

  it('bulk-triages the selected findings', async () => {
    renderAt('/findings', <FindingsPage />)
    await screen.findByText('AWS access key')
    await userEvent.click(screen.getByRole('checkbox', { name: 'Select AWS access key' }))
    await userEvent.click(screen.getByRole('checkbox', { name: 'Select GitHub token' }))
    expect(screen.getByText('2 selected')).toBeInTheDocument()
    await userEvent.click(screen.getByRole('button', { name: 'Apply' }))
    await waitFor(() => expect(db.triaged.map((t) => t.id).sort()).toEqual(['f1', 'f2']))
    expect(db.triaged[0]!.status).toBe('false_positive')
    expect(db.csrfHeaders).toEqual(['cerberus'])
  })

  it('hides triage controls from viewers', async () => {
    server.use(http.get('/v1/me', () => HttpResponse.json({ ...me, role: 'viewer' })))
    renderAt('/findings', <FindingsPage />)
    await screen.findByText('AWS access key')
    await waitFor(() => expect(screen.queryByRole('checkbox', { name: 'Select AWS access key' })).not.toBeInTheDocument())
  })
})
