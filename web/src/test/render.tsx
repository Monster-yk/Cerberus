import type { ReactNode } from 'react'
import { render } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { createMemoryRouter, RouterProvider } from 'react-router-dom'

/** renderAt mounts element at path inside a fresh QueryClient and router. */
export function renderAt(path: string, element: ReactNode, pattern = path.split('?')[0]!) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } })
  const router = createMemoryRouter(
    [
      { path: pattern, element },
      { path: '*', element: <p>elsewhere</p> },
    ],
    { initialEntries: [path] },
  )
  return { router, ...render(<QueryClientProvider client={qc}><RouterProvider router={router} /></QueryClientProvider>) }
}
