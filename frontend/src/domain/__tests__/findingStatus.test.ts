import { describe, it, expect } from 'vitest'
import { formatFindingStatus, findingStatusLabels } from '../findingStatus'

describe('findingStatusLabels', () => {
  it('covers all 6 known statuses', () => {
    const statuses = ['new', 'unreviewed', 'confirmed', 'false_positive', 'accepted_risk', 'fixed'] as const
    statuses.forEach((status) => {
      expect(findingStatusLabels[status]).toBeTruthy()
    })
  })
})

describe('formatFindingStatus', () => {
  it('returns Nuevo for new', () => { expect(formatFindingStatus('new')).toBe('Nuevo') })
  it('returns No revisado for unreviewed', () => { expect(formatFindingStatus('unreviewed')).toBe('No revisado') })
  it('returns Confirmado for confirmed', () => { expect(formatFindingStatus('confirmed')).toBe('Confirmado') })
  it('returns Falso positivo for false_positive', () => { expect(formatFindingStatus('false_positive')).toBe('Falso positivo') })
  it('returns Riesgo aceptado for accepted_risk', () => { expect(formatFindingStatus('accepted_risk')).toBe('Riesgo aceptado') })
  it('returns Corregido for fixed', () => { expect(formatFindingStatus('fixed')).toBe('Corregido') })
  it('returns raw value for unknown status', () => {
    expect(formatFindingStatus('some_unknown_status')).toBe('some_unknown_status')
  })
})
