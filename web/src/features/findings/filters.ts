import { SEVERITIES, STATUSES } from '@/api/client'

export const SCANNERS = ['secrets', 'deps', 'sast', 'iac', 'container', 'config'] as const

export type Filters = {
  severity: string[]
  status: string[]
  scanner: string[]
  q: string
  sort: string
  repository_id: string
  scan_id: string
  offset: number
}

const pick = (v: string | null, allowed: readonly string[]) => (v ? v.split(',').filter((s) => allowed.includes(s)) : [])

/** readFilters parses the URL; unknown values are dropped rather than sent to the API. */
export function readFilters(p: URLSearchParams): Filters {
  return {
    severity: pick(p.get('severity'), SEVERITIES),
    status: p.has('status') ? pick(p.get('status'), STATUSES) : ['open'],
    scanner: pick(p.get('scanner'), SCANNERS),
    q: p.get('q') ?? '',
    sort: p.get('sort') ?? '-severity',
    repository_id: p.get('repository_id') ?? '',
    scan_id: p.get('scan_id') ?? '',
    offset: Math.max(0, Number(p.get('offset')) || 0),
  }
}

export function writeFilters(f: Filters): URLSearchParams {
  const p = new URLSearchParams()
  if (f.severity.length) p.set('severity', f.severity.join(','))
  if (!(f.status.length === 1 && f.status[0] === 'open')) p.set('status', f.status.join(','))
  if (f.scanner.length) p.set('scanner', f.scanner.join(','))
  if (f.q) p.set('q', f.q)
  if (f.sort !== '-severity') p.set('sort', f.sort)
  if (f.repository_id) p.set('repository_id', f.repository_id)
  if (f.scan_id) p.set('scan_id', f.scan_id)
  if (f.offset) p.set('offset', String(f.offset))
  return p
}

export function toggle(list: string[], v: string): string[] {
  return list.includes(v) ? list.filter((x) => x !== v) : [...list, v]
}
