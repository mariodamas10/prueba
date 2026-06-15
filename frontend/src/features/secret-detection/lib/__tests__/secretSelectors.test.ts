import { describe, it, expect } from 'vitest'
import { formatStatusBreakdown } from '../secretSelectors'

describe('formatStatusBreakdown', () => {
  it('translates new to Nuevo', () => {
    const result = formatStatusBreakdown([{ label: 'new', value: 5 }] as any[])
    expect(result[0].label).toBe('Nuevo')
    expect(result[0].value).toBe(5)
  })
  it('translates fixed to Corregido', () => {
    const result = formatStatusBreakdown([{ label: 'fixed', value: 3 }] as any[])
    expect(result[0].label).toBe('Corregido')
  })
  it('translates all known statuses', () => {
    const statuses = ['new', 'unreviewed', 'confirmed', 'false_positive', 'accepted_risk', 'fixed']
    const input = statuses.map((label) => ({ label, value: 1 }))
    const result = formatStatusBreakdown(input as any[])
    result.forEach((item) => {
      expect(item.label).not.toBe(item)
      expect(item.label).not.toBe('new')
    })
  })
  it('preserves unknown status labels unchanged', () => {
    const result = formatStatusBreakdown([{ label: 'some_status', value: 1 }] as any[])
    expect(result[0].label).toBe('some_status')
  })
  it('preserves value field unchanged', () => {
    const result = formatStatusBreakdown([{ label: 'new', value: 42 }] as any[])
    expect(result[0].value).toBe(42)
  })
  it('returns empty array for empty input', () => {
    expect(formatStatusBreakdown([])).toHaveLength(0)
  })
  it('handles multiple items in order', () => {
    const input = [{ label: 'new', value: 10 }, { label: 'confirmed', value: 5 }]
    const result = formatStatusBreakdown(input as any[])
    expect(result).toHaveLength(2)
    expect(result[0].label).toBe('Nuevo')
    expect(result[1].label).toBe('Confirmado')
  })
})
