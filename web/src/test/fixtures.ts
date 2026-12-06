import type { Finding, Me, Overview, Package, RepoSummary, TrendPoint } from '@/api/client'

export const org = '00000000-0000-4000-8000-000000000001'

export const me: Me = { id: '00000000-0000-4000-8000-0000000000aa', login: 'octo', name: 'Octo', avatar_url: '', org_id: org, role: 'admin', api_key: false, orgs: [{ id: org, slug: 'acme', name: 'Acme', role: 'admin' }] }

export function finding(over: Partial<Finding> = {}): Finding {
  return {
    id: crypto.randomUUID(),
    scan_id: 's1',
    repository_id: 'r1',
    repository: 'acme/api',
    scanner: 'secrets',
    rule_id: 'aws-access-key',
    severity: 'critical',
    title: 'AWS access key',
    file: 'config/prod.env',
    line: 3,
    end_line: 3,
    snippet: 'AWS_KEY=AKIA****XY',
    message: '',
    remediation: 'Rotate the key.',
    cwe: 'CWE-798',
    fingerprint: 'fp',
    status: 'open',
    is_new: true,
    on_changed_line: true,
    created_at: new Date().toISOString(),
    ...over,
  }
}

export const overview: Overview = { open_critical: 3, open_high: 7, new_this_week: 4, mean_time_to_fix_hours: 48, repos_covered: 2, repos_total: 3 }

export const trend: TrendPoint[] = [
  { day: '2026-12-01', severity: 'critical', open: 2, new: 1 },
  { day: '2026-12-01', severity: 'high', open: 5, new: 0 },
  { day: '2026-12-02', severity: 'critical', open: 3, new: 1 },
]

export const repos: RepoSummary[] = [
  { id: 'r1', name: 'acme/api', url: '', fail_on: 'high', last_scan_at: null, last_status: 'succeeded', open_findings: 2, critical: 0, high: 2, medium: 0, low: 0 },
  { id: 'r2', name: 'acme/web', url: '', fail_on: 'high', last_scan_at: null, last_status: 'failed', open_findings: 5, critical: 3, high: 1, medium: 1, low: 0 },
]

const pkg = (name: string, version: string, parents: string[], direct = false): Package => ({
  id: `npm:${name}@${version}`,
  ecosystem: 'npm',
  name,
  version,
  direct,
  dev: false,
  license: 'MIT',
  parents,
})

export const packages: Package[] = [
  pkg('express', '4.17.1', [], true),
  pkg('body-parser', '1.19.0', ['npm:express@4.17.1']),
  pkg('qs', '6.7.0', ['npm:express@4.17.1', 'npm:body-parser@1.19.0']),
  pkg('debug', '2.6.9', ['npm:body-parser@1.19.0']),
]
