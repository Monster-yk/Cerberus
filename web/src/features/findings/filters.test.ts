import { readFilters, toggle, writeFilters } from './filters'

describe('finding filters', () => {
  it('defaults to open findings and drops unknown values', () => {
    const f = readFilters(new URLSearchParams('severity=critical,urgent&scanner=deps,evil'))
    expect(f.status).toEqual(['open'])
    expect(f.severity).toEqual(['critical'])
    expect(f.scanner).toEqual(['deps'])
    expect(f.sort).toBe('-severity')
  })
  it('round-trips through the URL', () => {
    const p = 'severity=critical%2Chigh&status=open%2Cfixed&q=aws&sort=-created_at&offset=200'
    expect(writeFilters(readFilters(new URLSearchParams(p))).toString()).toBe(p)
  })
  it('keeps default values out of the URL', () => {
    expect(writeFilters(readFilters(new URLSearchParams())).toString()).toBe('')
  })
  it('toggle adds and removes', () => {
    expect(toggle(['a'], 'b')).toEqual(['a', 'b'])
    expect(toggle(['a', 'b'], 'a')).toEqual(['b'])
  })
})
