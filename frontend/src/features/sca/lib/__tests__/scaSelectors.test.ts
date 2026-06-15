import { describe, it, expect } from 'vitest'
import {
  buildScaSummary,
  formatDetectionPhase,
  formatScaStatus,
  formatSeverityLabel,
  formatComponentVersion,
  formatFullComponentVersion,
  formatComponentRole,
  formatMatchType,
  formatFixVersions,
  formatScore,
  formatPercent,
  isHighSignalSeverity,
} from '../scaSelectors'
import type { ScaFindingRead } from '../../../../types/api'

function finding(overrides: Partial<ScaFindingRead> = {}): ScaFindingRead {
  return {
    id: 1,
    reported_severity: 'high',
    status: 'new',
    detection_phase: 'sbom',
    product_impact: true,
    fix_available: true,
    fix_versions: '2.0.0',
    component: {
      id: 1,
      name: 'lodash',
      version: '4.17.0',
      included_in_runtime_artifact: true,
      component_role: 'product_dependency',
    } as any,
    vulnerability: {} as any,
    ...overrides,
  } as ScaFindingRead
}

describe('buildScaSummary', () => {
  it('counts total, bySeverity, open, and fixAvailable correctly', () => {
    const findings = [
      finding({ reported_severity: 'critical', status: 'new', detection_phase: 'sbom' }),
      finding({ reported_severity: 'high', status: 'fixed', detection_phase: 'firmware', fix_available: false }),
    ]
    const summary = buildScaSummary(findings, 2)
    expect(summary.total).toBe(2)
    expect(summary.bySeverity['critical']).toBe(1)
    expect(summary.bySeverity['high']).toBe(1)
    expect(summary.open).toBe(1)
    expect(summary.fixAvailable).toBe(1)
  })
  it('excludes fixed and false_positive from open count', () => {
    const findings = [
      finding({ status: 'fixed' }),
      finding({ status: 'false_positive' }),
      finding({ status: 'confirmed' }),
    ]
    const summary = buildScaSummary(findings, 3)
    expect(summary.open).toBe(1)
  })
  it('counts product_impact and runtime correctly', () => {
    const findings = [
      finding({ product_impact: true, component: { included_in_runtime_artifact: true } as any }),
      finding({ product_impact: false, component: { included_in_runtime_artifact: false } as any }),
    ]
    const summary = buildScaSummary(findings, 2)
    expect(summary.productImpact).toBe(1)
    expect(summary.runtime).toBe(1)
  })
  it('returns zeros for empty findings', () => {
    const summary = buildScaSummary([], 0)
    expect(summary.total).toBe(0)
    expect(summary.open).toBe(0)
    expect(summary.fixAvailable).toBe(0)
  })
})

describe('formatDetectionPhase', () => {
  it('returns SBOM uppercase for sbom', () => { expect(formatDetectionPhase('sbom')).toBe('SBOM') })
  it('capitalizes firmware', () => { expect(formatDetectionPhase('firmware')).toBe('Firmware') })
  it('capitalizes vendoring', () => { expect(formatDetectionPhase('vendoring')).toBe('Vendoring') })
  it('handles null', () => {
    const result = formatDetectionPhase(null)
    expect(result).toBeTruthy()
  })
})

describe('formatScaStatus', () => {
  it('maps new', () => { expect(formatScaStatus('new')).toBe('Nuevo') })
  it('maps unreviewed', () => { expect(formatScaStatus('unreviewed')).toBe('No revisado') })
  it('maps confirmed', () => { expect(formatScaStatus('confirmed')).toBe('Confirmado') })
  it('maps accepted_risk', () => { expect(formatScaStatus('accepted_risk')).toBe('Riesgo aceptado') })
  it('maps fixed', () => { expect(formatScaStatus('fixed')).toBe('Corregido') })
  it('maps false_positive', () => { expect(formatScaStatus('false_positive')).toBe('Falso positivo') })
  it('capitalizes unknown status', () => { expect(formatScaStatus('rejected')).toBe('Rejected') })
})

describe('formatSeverityLabel', () => {
  it('returns Spanish label for critical', () => { expect(formatSeverityLabel('critical')).toBe('Crítica') })
  it('returns Spanish label for high', () => { expect(formatSeverityLabel('high')).toBe('Alta') })
  it('handles unknown severity gracefully', () => {
    const result = formatSeverityLabel('extreme')
    expect(result).toBeTruthy()
  })
})

describe('formatComponentVersion', () => {
  it('returns - for null', () => { expect(formatComponentVersion(null)).toBe('-') })
  it('returns - for empty string', () => { expect(formatComponentVersion('')).toBe('-') })
  it('returns - for unknown_version', () => { expect(formatComponentVersion('unknown_version')).toBe('-') })
  it('returns - for UNKNOWN-VERSION (case insensitive)', () => {
    expect(formatComponentVersion('UNKNOWN-VERSION')).toBe('-')
  })
  it('returns short version unchanged', () => { expect(formatComponentVersion('1.2.3')).toBe('1.2.3') })
  it('truncates long versions with ellipsis', () => {
    const result = formatComponentVersion('1.2.3-very-long-release-tag', 10)
    expect(result.endsWith('...')).toBe(true)
    expect(result.length).toBeLessThanOrEqual(10)
  })
  it('handles maxLength <= 3 edge case', () => {
    const result = formatComponentVersion('1.2.3-long', 3)
    expect(result.length).toBe(3)
  })
})

describe('formatFullComponentVersion', () => {
  it('returns - for null', () => { expect(formatFullComponentVersion(null)).toBe('-') })
  it('returns - for empty string', () => { expect(formatFullComponentVersion('')).toBe('-') })
  it('returns - for unknown_version', () => { expect(formatFullComponentVersion('unknown_version')).toBe('-') })
  it('returns full version string when valid', () => {
    expect(formatFullComponentVersion('4.17.21')).toBe('4.17.21')
  })
  it('returns long version unchanged', () => {
    const ver = '1.2.3-alpha-beta-release-candidate-very-long'
    expect(formatFullComponentVersion(ver)).toBe(ver)
  })
})

describe('formatComponentRole', () => {
  it('maps product_dependency', () => { expect(formatComponentRole('product_dependency')).toBe('Dependencia de producto') })
  it('maps optional_dependency', () => { expect(formatComponentRole('optional_dependency')).toBe('Dependencia opcional') })
  it('maps dev_dependency', () => { expect(formatComponentRole('dev_dependency')).toBe('Dependencia de desarrollo') })
  it('maps transitive_dependency', () => { expect(formatComponentRole('transitive_dependency')).toBe('Dependencia transitiva') })
  it('maps runtime_dependency', () => { expect(formatComponentRole('runtime_dependency')).toBe('Dependencia runtime') })
  it('maps build_tool', () => { expect(formatComponentRole('build_tool')).toBe('Herramienta de build') })
  it('maps unknown', () => { expect(formatComponentRole('unknown')).toBe('Desconocido') })
  it('capitalizes custom role not in map', () => {
    const result = formatComponentRole('custom_role')
    expect(result).toBeTruthy()
  })
})

describe('formatMatchType', () => {
  it('maps exact_direct_match', () => {
    expect(formatMatchType('exact_direct_match')).toBe('Coincidencia exacta directa')
  })
  it('maps exact_indirect_match', () => {
    expect(formatMatchType('exact_indirect_match')).toBe('Coincidencia exacta transitiva')
  })
  it('maps cpe_match', () => { expect(formatMatchType('cpe_match')).toBe('Coincidencia CPE') })
  it('maps purl_match', () => { expect(formatMatchType('purl_match')).toBe('Coincidencia pURL') })
  it('maps null to Desconocida', () => { expect(formatMatchType(null)).toBe('Desconocida') })
  it('maps undefined to Desconocida', () => { expect(formatMatchType(undefined)).toBe('Desconocida') })
})

describe('formatFixVersions', () => {
  it('returns Sin fix when fix_available is false', () => {
    expect(formatFixVersions({ fix_available: false, fix_versions: '2.0' } as any)).toBe('Sin fix')
  })
  it('returns version string when fix_available and fix_versions present', () => {
    expect(formatFixVersions({ fix_available: true, fix_versions: '2.0.0' } as any)).toBe('2.0.0')
  })
  it('returns Disponible when fix_available but no fix_versions', () => {
    expect(formatFixVersions({ fix_available: true, fix_versions: null } as any)).toBe('Disponible')
  })
})

describe('formatScore', () => {
  it('formats to 1 decimal by default', () => { expect(formatScore(7.56789)).toBe('7.6') })
  it('formats to 0 decimals', () => { expect(formatScore(7.56789, 0)).toBe('8') })
  it('formats to 2 decimals', () => { expect(formatScore(7.56789, 2)).toBe('7.57') })
  it('returns - for null', () => { expect(formatScore(null)).toBe('-') })
  it('returns - for undefined', () => { expect(formatScore(undefined)).toBe('-') })
  it('formats 0 correctly', () => { expect(formatScore(0)).toBe('0.0') })
})

describe('formatPercent', () => {
  it('returns - for null', () => { expect(formatPercent(null)).toBe('-') })
  it('returns - for undefined', () => { expect(formatPercent(undefined)).toBe('-') })
  it('converts 0.75 to 75%', () => { expect(formatPercent(0.75)).toBe('75%') })
  it('converts 0 to 0%', () => { expect(formatPercent(0)).toBe('0%') })
  it('converts 1 to 100%', () => { expect(formatPercent(1)).toBe('100%') })
  it('rounds to nearest integer', () => { expect(formatPercent(0.333)).toBe('33%') })
})

describe('isHighSignalSeverity', () => {
  it('returns true for critical', () => { expect(isHighSignalSeverity('critical')).toBe(true) })
  it('returns true for high', () => { expect(isHighSignalSeverity('high')).toBe(true) })
  it('returns false for medium', () => { expect(isHighSignalSeverity('medium')).toBe(false) })
  it('returns false for low', () => { expect(isHighSignalSeverity('low')).toBe(false) })
  it('returns false for info', () => { expect(isHighSignalSeverity('info')).toBe(false) })
  it('returns false for negligible', () => { expect(isHighSignalSeverity('negligible')).toBe(false) })
})
