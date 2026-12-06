import { screen } from '@testing-library/react'
import { trend } from '@/test/fixtures'
import { renderAt } from '@/test/render'
import DashboardPage, { pivot } from './DashboardPage'

describe('dashboard', () => {
  it('pivots trend rows into one row per day', () => {
    expect(pivot(trend)).toEqual([
      { day: '2026-12-01', critical: 2, high: 5, medium: 0, low: 0 },
      { day: '2026-12-02', critical: 3, high: 0, medium: 0, low: 0 },
    ])
  })
  it('shows KPI cards from the API', async () => {
    renderAt('/', <DashboardPage />)
    expect(await screen.findByText('Open critical')).toBeInTheDocument()
    expect(screen.getByText('3')).toBeInTheDocument()
    expect(screen.getByText('2.0d')).toBeInTheDocument()
    expect(screen.getByText('2 of 3 repositories scanned')).toBeInTheDocument()
  })
})
