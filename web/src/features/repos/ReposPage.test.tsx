import { screen, within } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { renderAt } from '@/test/render'
import ReposPage from './ReposPage'

describe('repositories page', () => {
  it('sorts by risk and filters by search', async () => {
    renderAt('/repositories', <ReposPage />)
    await screen.findByText('acme/web')
    const rows = () => screen.getAllByRole('row').slice(1).map((r) => within(r).getAllByRole('cell')[0]!.textContent)
    expect(rows()).toEqual(['acme/web', 'acme/api']) // riskier first
    await userEvent.type(screen.getByRole('searchbox', { name: 'Search repositories' }), 'api')
    expect(rows()).toEqual(['acme/api'])
  })
})
