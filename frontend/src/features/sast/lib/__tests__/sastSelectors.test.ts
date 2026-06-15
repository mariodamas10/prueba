import { describe, it, expect } from 'vitest'
import { formatLineRange, formatSastPrecision } from '../sastSelectors'
import type { SastFindingLocationRead } from '../../../../types/api'

function location(overrides: Partial<SastFindingLocationRead> = {}): SastFindingLocationRead {
  return {
    id: 'loc-1',
    file_path: 'src/security/parser.c',
    start_line: 10,
    end_line: null,
    start_column: null,
    end_column: null,
    function_name: null,
    message: null,
    ...overrides,
  }
}

describe('formatLineRange', () => {
  it('formats single line with no column', () => {
    expect(formatLineRange(location({ start_line: 42 }))).toBe('L42')
  })
  it('formats single line with start column', () => {
    expect(formatLineRange(location({ start_line: 42, start_column: 8 }))).toBe('L42:8')
  })
  it('formats range with start and end columns', () => {
    expect(
      formatLineRange(location({ start_line: 10, start_column: 1, end_line: 15, end_column: 5 }))
    ).toBe('L10:1 - L15:5')
  })
  it('formats range without end column', () => {
    expect(formatLineRange(location({ start_line: 10, end_line: 15 }))).toBe('L10 - L15')
  })
  it('formats range with start column but no end column', () => {
    expect(
      formatLineRange(location({ start_line: 10, start_column: 3, end_line: 15 }))
    ).toBe('L10:3 - L15')
  })
})

describe('formatSastPrecision', () => {
  it('returns - for null', () => { expect(formatSastPrecision(null)).toBe('-') })
  it('returns - for undefined', () => { expect(formatSastPrecision(undefined)).toBe('-') })
  it('maps very-high (hyphen)', () => { expect(formatSastPrecision('very-high')).toBe('Muy alta') })
  it('maps very_high (underscore, normalized to hyphen)', () => { expect(formatSastPrecision('very_high')).toBe('Muy alta') })
  it('maps high', () => { expect(formatSastPrecision('high')).toBe('Alta') })
  it('maps medium', () => { expect(formatSastPrecision('medium')).toBe('Media') })
  it('maps low', () => { expect(formatSastPrecision('low')).toBe('Baja') })
  it('returns raw value for unknown precision', () => {
    expect(formatSastPrecision('unknown-level')).toBe('unknown-level')
  })
  it('returns raw value for empty string', () => {
    expect(formatSastPrecision('  ')).toBe('  ')
  })
})
