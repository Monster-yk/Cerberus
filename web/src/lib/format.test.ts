import { duration, riskScore, shortSha, timeAgo } from './format'

describe('format', () => {
  const now = new Date('2026-12-06T12:00:00Z')
  it('timeAgo picks the largest unit', () => {
    expect(timeAgo('2026-12-06T11:59:30Z', now)).toBe('just now')
    expect(timeAgo('2026-12-06T11:00:00Z', now)).toBe('1 hour ago')
    expect(timeAgo('2026-12-03T12:00:00Z', now)).toBe('3 days ago')
    expect(timeAgo(null, now)).toBe('—')
  })
  it('duration formats seconds and minutes', () => {
    expect(duration('2026-12-06T12:00:00Z', '2026-12-06T12:00:42Z')).toBe('42s')
    expect(duration('2026-12-06T12:00:00Z', '2026-12-06T12:02:05Z')).toBe('2m 5s')
    expect(duration(null, '2026-12-06T12:00:00Z')).toBe('—')
  })
  it('riskScore weights severities and caps at 100', () => {
    expect(riskScore({ critical: 0, high: 0, medium: 0, low: 0 })).toBe(0)
    expect(riskScore({ critical: 1, high: 2, medium: 1, low: 1 })).toBe(49)
    expect(riskScore({ critical: 9, high: 0, medium: 0, low: 0 })).toBe(100)
  })
  it('shortSha', () => expect(shortSha('0123456789abcdef')).toBe('0123456'))
})
