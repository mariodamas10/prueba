import { describe, it, expect } from 'vitest'
import { componentRoleLabel, componentRoleOptions } from '../sbomDomain'

describe('componentRoleOptions', () => {
  it('contains at least 6 roles', () => {
    expect(componentRoleOptions.length).toBeGreaterThanOrEqual(6)
  })
  it('includes unknown role', () => {
    const unknown = componentRoleOptions.find((o) => o.value === 'unknown')
    expect(unknown).toBeDefined()
  })
  it('includes product_dependency', () => {
    const role = componentRoleOptions.find((o) => o.value === 'product_dependency')
    expect(role).toBeDefined()
    expect(role?.label).toBeTruthy()
  })
  it('each option has non-empty label and value', () => {
    componentRoleOptions.forEach((option) => {
      expect(option.value).toBeTruthy()
      expect(option.label).toBeTruthy()
    })
  })
})

describe('componentRoleLabel', () => {
  it('returns label for product_dependency', () => {
    expect(componentRoleLabel('product_dependency')).toBe('Directa')
  })
  it('returns label for dev_dependency', () => {
    expect(componentRoleLabel('dev_dependency')).toBe('Desarrollo')
  })
  it('returns label for unknown', () => {
    expect(componentRoleLabel('unknown')).toBe('Desconocida')
  })
  it('returns undefined for completely unmapped role', () => {
    expect(componentRoleLabel('non_existent_role')).toBeUndefined()
  })
})
