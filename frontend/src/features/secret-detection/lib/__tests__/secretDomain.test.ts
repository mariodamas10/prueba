import { describe, it, expect } from 'vitest'
import { secretStatusOptions } from '../secretDomain'

describe('secretStatusOptions', () => {
  it('first option has empty value (all statuses)', () => {
    expect(secretStatusOptions[0].value).toBe('')
  })
  it('has more than one option', () => {
    expect(secretStatusOptions.length).toBeGreaterThan(1)
  })
  it('each option has a non-empty label', () => {
    secretStatusOptions.forEach((o) => {
      expect(o.label.length).toBeGreaterThan(0)
    })
  })
  it('includes known status new', () => {
    expect(secretStatusOptions.some((o) => o.value === 'new')).toBe(true)
  })
  it('includes known status confirmed', () => {
    expect(secretStatusOptions.some((o) => o.value === 'confirmed')).toBe(true)
  })
})
