import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { db } from '@/test/handlers'
import { renderAt } from '@/test/render'
import FindingDetailPage, { cweURL, triageSchema } from './FindingDetailPage'

describe('finding detail', () => {
  it('links CWEs only for well-formed IDs', () => {
    expect(cweURL('CWE-798')).toBe('https://cwe.mitre.org/data/definitions/798.html')
    expect(cweURL('javascript:alert(1)')).toBeNull()
  })

  it('validates comments with zod', () => {
    expect(triageSchema.safeParse({ status: 'fixed', comment: 'ok' }).success).toBe(true)
    expect(triageSchema.safeParse({ status: 'closed', comment: '' }).success).toBe(false)
    expect(triageSchema.safeParse({ status: 'fixed', comment: 'x'.repeat(2001) }).success).toBe(false)
  })

  it('shows the snippet as text and saves a triage decision', async () => {
    renderAt('/findings/f3', <FindingDetailPage />, '/findings/:id')
    expect(await screen.findByText('<img src=x onerror=alert(1)>')).toBeInTheDocument()
    expect(document.querySelector('img[src="x"]')).toBeNull()

    await userEvent.selectOptions(screen.getByRole('combobox', { name: 'Status' }), 'false_positive')
    await userEvent.type(screen.getByRole('textbox', { name: 'Comment' }), 'test fixture')
    await userEvent.click(screen.getByRole('button', { name: 'Save' }))
    await waitFor(() => expect(db.triaged).toEqual([{ id: 'f3', status: 'false_positive', comment: 'test fixture' }]))
    expect(db.csrfHeaders).toEqual(['cerberus'])
  })
})
