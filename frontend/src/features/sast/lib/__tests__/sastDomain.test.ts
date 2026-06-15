import { describe, it, expect } from 'vitest'
import { sastToolOptions, findingStatusOptions } from '../sastDomain'

describe('sastToolOptions', () => {
  it('first option has empty value (all tools)', () => {
    expect(sastToolOptions[0].value).toBe('')
  })
  it('includes codeql option', () => {
    expect(sastToolOptions.some((o) => o.value === 'codeql')).toBe(true)
  })
  it('includes coverity-standard option', () => {
    expect(sastToolOptions.some((o) => o.value === 'coverity-standard')).toBe(true)
  })
  it('each option has a non-empty label', () => {
    sastToolOptions.forEach((o) => {
      expect(o.label.length).toBeGreaterThan(0)
    })
  })
})

describe('findingStatusOptions', () => {
  it('first option has empty value (all statuses)', () => {
    expect(findingStatusOptions[0].value).toBe('')
  })
  it('has more than one option', () => {
    expect(findingStatusOptions.length).toBeGreaterThan(1)
  })
  it('each option has a label', () => {
    findingStatusOptions.forEach((o) => {
      expect(o.label.length).toBeGreaterThan(0)
    })
  })
})
