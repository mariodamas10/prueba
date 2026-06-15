import { describe, it, expect } from 'vitest'
import { normalizeSeverity, totalSeverity, severityOrder } from '../severity'

describe('severityOrder', () => {
  it('contains 6 levels in priority order', () => {
    expect(severityOrder).toEqual(['critical', 'high', 'medium', 'low', 'info', 'negligible'])
  })
})

describe('normalizeSeverity', () => {
  it('returns known severity unchanged', () => {
    expect(normalizeSeverity('critical')).toBe('critical')
    expect(normalizeSeverity('high')).toBe('high')
    expect(normalizeSeverity('medium')).toBe('medium')
    expect(normalizeSeverity('low')).toBe('low')
    expect(normalizeSeverity('info')).toBe('info')
    expect(normalizeSeverity('negligible')).toBe('negligible')
  })
  it('normalizes uppercase to lowercase', () => {
    expect(normalizeSeverity('CRITICAL')).toBe('critical')
    expect(normalizeSeverity('HIGH')).toBe('high')
  })
  it('returns unknown for unrecognized severity', () => {
    expect(normalizeSeverity('extreme')).toBe('unknown')
    expect(normalizeSeverity('urgent')).toBe('unknown')
  })
  it('returns negligible for null', () => {
    expect(normalizeSeverity(null)).toBe('negligible')
  })
  it('returns negligible for undefined', () => {
    expect(normalizeSeverity(undefined)).toBe('negligible')
  })
  it('returns negligible for empty string', () => {
    expect(normalizeSeverity('')).toBe('negligible')
  })
})

describe('totalSeverity', () => {
  it('sums all severity level counts', () => {
    const counts = { critical: 2, high: 3, medium: 5, low: 1, info: 0, negligible: 1 }
    expect(totalSeverity(counts)).toBe(12)
  })
  it('returns 0 for empty counts object', () => {
    expect(totalSeverity({})).toBe(0)
  })
  it('ignores keys not in severityOrder', () => {
    const counts = { critical: 1, unknown_key: 99 }
    expect(totalSeverity(counts)).toBe(1)
  })
  it('handles missing keys as 0', () => {
    expect(totalSeverity({ critical: 5 })).toBe(5)
  })
})
