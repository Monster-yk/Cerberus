export function shortSha(sha: string): string {
  return sha.slice(0, 7)
}

export function timeAgo(iso: string | null | undefined, now: Date = new Date()): string {
  if (!iso) return '—'
  const s = Math.round((now.getTime() - new Date(iso).getTime()) / 1000)
  if (s < 60) return 'just now'
  const units: [number, string][] = [
    [60, 'minute'],
    [3600, 'hour'],
    [86400, 'day'],
    [2592000, 'month'],
  ]
  let out = `${Math.floor(s / 31536000)} years ago`
  for (let i = units.length - 1; i >= 0; i--) {
    const [size, name] = units[i]!
    if (s >= size) {
      const n = Math.floor(s / size)
      out = `${n} ${name}${n === 1 ? '' : 's'} ago`
      break
    }
  }
  return out
}

export function duration(start: string | null | undefined, end: string | null | undefined): string {
  if (!start || !end) return '—'
  const s = Math.max(0, Math.round((new Date(end).getTime() - new Date(start).getTime()) / 1000))
  if (s < 60) return `${s}s`
  return `${Math.floor(s / 60)}m ${s % 60}s`
}

/** riskScore is a placeholder until Phase 8: weighted open findings, capped at 100. */
export function riskScore(c: { critical: number; high: number; medium: number; low: number }): number {
  return Math.min(100, c.critical * 25 + c.high * 10 + c.medium * 3 + c.low)
}

export function label(s: string): string {
  return s.replace(/_/g, ' ')
}
