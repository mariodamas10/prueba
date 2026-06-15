import { describe, it, expect } from 'vitest'
import { routeFromHash, hashFromRoute } from '../routes'

describe('routeFromHash', () => {
  it('returns overview for empty hash', () => {
    expect(routeFromHash('')).toBe('overview')
  })
  it('returns overview for unrecognized hash', () => {
    expect(routeFromHash('#/unknown-route')).toBe('overview')
  })
  it('maps #/secrets', () => { expect(routeFromHash('#/secrets')).toBe('secrets') })
  it('maps #/sast', () => { expect(routeFromHash('#/sast')).toBe('sast') })
  it('maps #/sbom', () => { expect(routeFromHash('#/sbom')).toBe('sbom') })
  it('maps #/sca', () => { expect(routeFromHash('#/sca')).toBe('sca') })
  it('maps #/fuzzing', () => { expect(routeFromHash('#/fuzzing')).toBe('fuzzing') })
  it('maps #/hardening', () => { expect(routeFromHash('#/hardening')).toBe('hardening') })
  it('maps #/monitor', () => { expect(routeFromHash('#/monitor')).toBe('monitor') })
  it('maps #/audit', () => { expect(routeFromHash('#/audit')).toBe('audit') })
})

describe('hashFromRoute', () => {
  it('returns #/ for overview', () => { expect(hashFromRoute('overview')).toBe('#/') })
  it('maps secrets', () => { expect(hashFromRoute('secrets')).toBe('#/secrets') })
  it('maps sast', () => { expect(hashFromRoute('sast')).toBe('#/sast') })
  it('maps sbom', () => { expect(hashFromRoute('sbom')).toBe('#/sbom') })
  it('maps sca', () => { expect(hashFromRoute('sca')).toBe('#/sca') })
  it('maps fuzzing', () => { expect(hashFromRoute('fuzzing')).toBe('#/fuzzing') })
  it('maps hardening', () => { expect(hashFromRoute('hardening')).toBe('#/hardening') })
  it('maps monitor', () => { expect(hashFromRoute('monitor')).toBe('#/monitor') })
  it('maps audit', () => { expect(hashFromRoute('audit')).toBe('#/audit') })
})

describe('round-trip: hashFromRoute → routeFromHash', () => {
  const routes = ['secrets', 'sast', 'sbom', 'sca', 'fuzzing', 'hardening', 'monitor', 'audit', 'overview'] as const
  routes.forEach((route) => {
    it(`round-trips ${route}`, () => {
      expect(routeFromHash(hashFromRoute(route))).toBe(route)
    })
  })
})
