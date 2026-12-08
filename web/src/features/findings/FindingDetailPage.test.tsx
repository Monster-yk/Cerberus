import { screen, waitFor } from '@testing-library/react'
import userEvent from '@testing-library/user-event'
import { db } from '@/test/handlers'
import { renderAt } from '@/test/render'
import { render } from '@testing-library/react'
import FindingDetailPage, { cweURL, DataFlow, triageSchema } from './FindingDetailPage'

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

  it('renders a data-flow trace from source to sink as text', () => {
    render(
      <DataFlow
        trace={[
          { file: 'routes/u.js', line: 3, kind: 'source', snippet: 'const id = req.query.id' },
          { file: 'db/repo.js', line: 2, kind: 'sink', snippet: '<script>db.query(q)</script>' },
        ]}
      />,
    )
    const items = screen.getAllByRole('listitem')
    expect(items).toHaveLength(2)
    expect(items[0]).toHaveTextContent('Source routes/u.js:3')
    expect(items[1]).toHaveTextContent('<script>db.query(q)</script>')
    expect(document.querySelector('script')).toBeNull()
  })

  it('explains a finding as plain text and opens a fix PR', async () => {
    renderAt('/findings/f3', <FindingDetailPage />, '/findings/:id')
    await userEvent.click(await screen.findByRole('button', { name: 'Explain this finding' }))
    expect(await screen.findByText('<b>User input</b> reaches the query.')).toBeInTheDocument()
    expect(document.querySelector('b')).toBeNull()
    expect(screen.getByText(/ollama\/test/)).toBeInTheDocument()

    expect(await screen.findByLabelText('Fix diff')).toHaveTextContent('+sha256.Sum(b)')
    await userEvent.click(screen.getByRole('button', { name: 'Open fix pull request' }))
    expect(await screen.findByRole('link', { name: 'pull request #42' })).toHaveAttribute('href', 'https://github.com/acme/app/pull/42')
  })
})
