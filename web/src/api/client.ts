import type { components } from './schema'

export type Schemas = components['schemas']
export type Finding = Schemas['Finding']
export type FindingPage = Schemas['FindingPage']
export type FindingEvent = Schemas['FindingEvent']
export type Me = Schemas['Me']
export type Overview = Schemas['Overview']
export type TrendPoint = Schemas['TrendPoint']
export type RepoSummary = Schemas['RepoSummary']
export type ScanRow = Schemas['ScanRow']
export type ScanProgress = Schemas['ScanProgress']
export type Package = Schemas['Package']
export type Rule = Schemas['Rule']
export type RepoSettings = Schemas['RepoSettings']
export type RepoSettingsInput = Schemas['RepoSettingsInput']
export type AuditEntry = Schemas['AuditEntry']
export type APIKey = Schemas['APIKey']
export type NotificationSettings = Schemas['NotificationSettings']
export type Problem = Schemas['Problem']
export type Severity = Schemas['Severity']
export type TriageStatus = Schemas['TriageStatus']
export type Explanation = Schemas['Explanation']
export type FixPreview = Schemas['FixPreview']

export const SEVERITIES: readonly Severity[] = ['critical', 'high', 'medium', 'low', 'info']
export const STATUSES: readonly TriageStatus[] = ['open', 'acknowledged', 'false_positive', 'wont_fix', 'fixed']

/** ApiError carries the RFC 9457 problem so forms can map field errors. */
export class ApiError extends Error {
  readonly status: number
  readonly problem: Problem | undefined

  constructor(status: number, problem?: Problem) {
    super(problem?.detail ?? problem?.title ?? `Request failed (${status})`)
    this.status = status
    this.problem = problem
  }

  fieldErrors(): Record<string, string> {
    const out: Record<string, string> = {}
    for (const e of this.problem?.errors ?? []) out[e.field] = e.message
    return out
  }
}

type Method = 'GET' | 'POST' | 'PUT' | 'PATCH' | 'DELETE'

/** request wraps fetch: same-origin cookies, the CSRF header, JSON in and out. */
export async function request<T>(method: Method, path: string, body?: unknown, signal?: AbortSignal): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (method !== 'GET') headers['X-Requested-By'] = 'cerberus'
  if (body !== undefined) headers['Content-Type'] = 'application/json'
  const res = await fetch(path, {
    method,
    headers,
    credentials: 'same-origin',
    body: body === undefined ? null : JSON.stringify(body),
    signal: signal ?? null,
  })
  if (res.status === 204) return undefined as T
  const text = await res.text()
  const data: unknown = text ? JSON.parse(text) : undefined
  if (!res.ok) throw new ApiError(res.status, data as Problem | undefined)
  return data as T
}

export const api = {
  get: <T>(path: string, signal?: AbortSignal) => request<T>('GET', path, undefined, signal),
  post: <T>(path: string, body?: unknown) => request<T>('POST', path, body),
  put: <T>(path: string, body?: unknown) => request<T>('PUT', path, body),
  patch: <T>(path: string, body?: unknown) => request<T>('PATCH', path, body),
  del: <T>(path: string) => request<T>('DELETE', path),
}

/** qs builds a query string, skipping empty values. */
export function qs(params: Record<string, string | number | undefined | null>): string {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) {
    if (v !== undefined && v !== null && v !== '') p.set(k, String(v))
  }
  const s = p.toString()
  return s ? `?${s}` : ''
}

export type Items<T> = { items: T[] }
