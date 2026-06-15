import { describe, it, expect } from 'vitest'
import {
  formatNumber,
  shortSha,
  formatDateTime,
  formatDuration,
  compactPath,
} from '../format'

describe('formatNumber', () => {
  it('returns - for null', () => { expect(formatNumber(null)).toBe('-') })
  it('returns - for undefined', () => { expect(formatNumber(undefined)).toBe('-') })
  it('formats millions', () => { expect(formatNumber(1_500_000)).toBe('1.5M') })
  it('formats negative millions', () => { expect(formatNumber(-2_000_000)).toBe('-2.0M') })
  it('formats thousands', () => { expect(formatNumber(2_500)).toBe('2.5k') })
  it('formats negative thousands', () => { expect(formatNumber(-1_200)).toBe('-1.2k') })
  it('formats small numbers', () => { expect(formatNumber(42)).toBe('42') })
  it('formats zero', () => { expect(formatNumber(0)).toBe('0') })
})

describe('shortSha', () => {
  it('slices first 10 characters', () => {
    expect(shortSha('abc123def456789')).toBe('abc123def4')
  })
  it('returns full string when shorter than 10', () => {
    expect(shortSha('abc')).toBe('abc')
  })
  it('returns sin commit for null', () => { expect(shortSha(null)).toBe('sin commit') })
  it('returns sin commit for undefined', () => { expect(shortSha(undefined)).toBe('sin commit') })
  it('returns sin commit for empty string', () => { expect(shortSha('')).toBe('sin commit') })
})

describe('formatDateTime', () => {
  it('returns - for null', () => { expect(formatDateTime(null)).toBe('-') })
  it('returns - for undefined', () => { expect(formatDateTime(undefined)).toBe('-') })
  it('formats a valid ISO date string', () => {
    const result = formatDateTime('2024-03-15T10:30:00Z')
    expect(result).toMatch(/2024/)
  })
})

describe('formatDuration', () => {
  it('returns - when start is null', () => {
    expect(formatDuration(null, '2024-01-01T00:01:00Z')).toBe('-')
  })
  it('returns - when end is null', () => {
    expect(formatDuration('2024-01-01T00:00:00Z', null)).toBe('-')
  })
  it('returns - for invalid dates', () => {
    expect(formatDuration('not-a-date', 'not-a-date')).toBe('-')
  })
  it('returns at least 1 min for sub-minute durations', () => {
    expect(formatDuration('2024-01-01T00:00:00Z', '2024-01-01T00:00:30Z')).toBe('1 min')
  })
  it('formats exact minutes', () => {
    expect(formatDuration('2024-01-01T00:00:00Z', '2024-01-01T00:05:00Z')).toBe('5 min')
  })
  it('formats hours and minutes', () => {
    const result = formatDuration('2024-01-01T00:00:00Z', '2024-01-01T01:30:00Z')
    expect(result).toContain('1 h')
    expect(result).toContain('30 min')
  })
  it('formats days', () => {
    const result = formatDuration('2024-01-01T00:00:00Z', '2024-01-03T02:15:00Z')
    expect(result).toContain('2 d')
  })
  it('returns - for negative duration', () => {
    expect(formatDuration('2024-01-01T00:01:00Z', '2024-01-01T00:00:00Z')).toBe('-')
  })
})

describe('compactPath', () => {
  it('returns path unchanged when segments ≤ maxSegments', () => {
    expect(compactPath('src/foo/bar', 3)).toBe('src/foo/bar')
  })
  it('truncates long paths to last 3 segments by default', () => {
    expect(compactPath('/a/b/c/d/e.ts')).toBe('.../c/d/e.ts')
  })
  it('handles backslash separators', () => {
    const result = compactPath('C:\\Users\\foo\\bar\\baz\\file.ts')
    expect(result).toContain('...')
  })
  it('respects custom maxSegments', () => {
    expect(compactPath('a/b/c/d/e', 2)).toBe('.../d/e')
  })
})
