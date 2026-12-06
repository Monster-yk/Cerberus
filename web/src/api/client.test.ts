import { http, HttpResponse } from 'msw'
import { server } from '@/test/server'
import { api, ApiError, qs } from './client'

describe('api client', () => {
  it('builds query strings without empty values', () => {
    expect(qs({ a: 'x', b: '', c: undefined, d: 0 })).toBe('?a=x&d=0')
    expect(qs({})).toBe('')
  })

  it('turns problem responses into ApiError with field errors', async () => {
    server.use(
      http.put('/v1/x', () =>
        HttpResponse.json({ type: 'about:blank', title: 'Bad Request', status: 400, errors: [{ field: 'fail_on', message: 'bad' }] }, { status: 400 }),
      ),
    )
    const err = await api.put('/v1/x', {}).catch((e: unknown) => e)
    expect(err).toBeInstanceOf(ApiError)
    expect((err as ApiError).status).toBe(400)
    expect((err as ApiError).fieldErrors()).toEqual({ fail_on: 'bad' })
  })

  it('sends the CSRF header on mutations only', async () => {
    const seen: (string | null)[] = []
    server.use(
      http.all('/v1/echo', ({ request }) => {
        seen.push(request.headers.get('X-Requested-By'))
        return new HttpResponse(null, { status: 204 })
      }),
    )
    await api.get('/v1/echo')
    await api.post('/v1/echo', {})
    expect(seen).toEqual([null, 'cerberus'])
  })
})
