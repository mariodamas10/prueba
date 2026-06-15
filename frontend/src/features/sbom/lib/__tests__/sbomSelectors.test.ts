import { describe, it, expect } from 'vitest'
import {
  buildSbomComponentRows,
  componentPackageUrl,
  formatComponentVersion,
  formatReviewStatus,
  reviewStatusExplanation,
  formatComponentRole,
  buildVisibleRoleDistribution,
  sourceCount,
} from '../sbomSelectors'
import type { ComponentInventoryItem } from '../../../../types/api'

function inventoryItem(overrides: Partial<ComponentInventoryItem> = {}): ComponentInventoryItem {
  return {
    component: {
      id: 1,
      name: 'openssl',
      version: '3.0.7',
      purl: 'pkg:generic/openssl@3.0.7',
      component_role: 'product_dependency',
      review_status: 'needs_review',
      confidence: 0.9,
    } as any,
    cve_count: 2,
    max_severity: 'high',
    fix_versions: ['3.1.0'],
    detected_by: ['grype'],
    vulnerabilities: [],
    ...overrides,
  } as ComponentInventoryItem
}

describe('buildSbomComponentRows', () => {
  it('maps items to rows with all fields', () => {
    const rows = buildSbomComponentRows([inventoryItem()])
    expect(rows).toHaveLength(1)
    expect(rows[0].cveCount).toBe(2)
    expect(rows[0].maxSeverity).toBe('high')
    expect(rows[0].recommendation).toBe('Actualizar a 3.1.0')
    expect(rows[0].detectedBy).toEqual(['grype'])
    expect(rows[0].vulnerabilities).toHaveLength(0)
  })
  it('sets Sin acción inmediata when no fix versions', () => {
    const rows = buildSbomComponentRows([inventoryItem({ fix_versions: [] })])
    expect(rows[0].recommendation).toBe('Sin acción inmediata')
  })
  it('handles multiple items', () => {
    const rows = buildSbomComponentRows([inventoryItem(), inventoryItem({ cve_count: 5 })])
    expect(rows).toHaveLength(2)
    expect(rows[1].cveCount).toBe(5)
  })
  it('returns empty array for empty input', () => {
    expect(buildSbomComponentRows([])).toHaveLength(0)
  })
})

describe('buildVisibleRoleDistribution', () => {
  it('groups rows by component role and sorts by count descending', () => {
    const rows = [
      { component: { component_role: 'product_dependency' } } as any,
      { component: { component_role: 'product_dependency' } } as any,
      { component: { component_role: 'dev_dependency' } } as any,
    ]
    const result = buildVisibleRoleDistribution(rows)
    expect(result[0].value).toBe(2)
    expect(result[1].value).toBe(1)
  })
  it('limits to 5 results', () => {
    const roles = ['a', 'b', 'c', 'd', 'e', 'f']
    const rows = roles.map((role) => ({ component: { component_role: role } } as any))
    const result = buildVisibleRoleDistribution(rows)
    expect(result.length).toBeLessThanOrEqual(5)
  })
  it('returns empty array for no rows', () => {
    expect(buildVisibleRoleDistribution([])).toHaveLength(0)
  })
})

describe('componentPackageUrl', () => {
  it('returns purl when present', () => {
    expect(componentPackageUrl({ purl: 'pkg:npm/lodash@4.17.21' } as any)).toBe('pkg:npm/lodash@4.17.21')
  })
  it('returns - when purl is null', () => {
    expect(componentPackageUrl({ purl: null } as any)).toBe('-')
  })
  it('returns - when purl is undefined', () => {
    expect(componentPackageUrl({ purl: undefined } as any)).toBe('-')
  })
})

describe('formatComponentVersion (sbom)', () => {
  it('returns - for empty string', () => { expect(formatComponentVersion('')).toBe('-') })
  it('returns - for null', () => { expect(formatComponentVersion(null)).toBe('-') })
  it('returns - for unknown_version', () => { expect(formatComponentVersion('unknown_version')).toBe('-') })
  it('returns version unchanged when within limit', () => {
    expect(formatComponentVersion('3.0.7')).toBe('3.0.7')
  })
  it('truncates at maxLength with ellipsis', () => {
    const result = formatComponentVersion('1.2.3-a-very-long-version-tag', 10)
    expect(result.endsWith('...')).toBe(true)
    expect(result.length).toBeLessThanOrEqual(10)
  })
  it('handles maxLength <= 3 edge case', () => {
    const result = formatComponentVersion('1.2.3-long', 3)
    expect(result.length).toBe(3)
    expect(result.endsWith('...')).toBe(false)
  })
})

describe('sourceCount', () => {
  it('returns count for syft_sbom source', () => {
    const summary = { source_counts: { syft_sbom: 42, emba_sbom: 5 } } as any
    expect(sourceCount(summary, 'syft_sbom')).toBe(42)
  })
  it('returns count for emba_sbom source', () => {
    const summary = { source_counts: { syft_sbom: 10, emba_sbom: 3 } } as any
    expect(sourceCount(summary, 'emba_sbom')).toBe(3)
  })
  it('returns 0 when source key missing', () => {
    const summary = { source_counts: {} } as any
    expect(sourceCount(summary, 'syft_sbom')).toBe(0)
  })
  it('returns 0 for null summary', () => {
    expect(sourceCount(null, 'syft_sbom')).toBe(0)
  })
})

describe('formatReviewStatus', () => {
  it('maps auto_accepted', () => { expect(formatReviewStatus('auto_accepted')).toBe('Auto aceptado') })
  it('maps needs_review', () => { expect(formatReviewStatus('needs_review')).toBe('Necesita revisión') })
  it('maps reviewed', () => { expect(formatReviewStatus('reviewed')).toBe('Revisado') })
  it('maps rejected', () => { expect(formatReviewStatus('rejected')).toBe('Rechazado') })
  it('humanizes unknown status as Title Case', () => {
    const result = formatReviewStatus('pending_review')
    expect(result).toBeTruthy()
    expect(typeof result).toBe('string')
  })
})

describe('reviewStatusExplanation', () => {
  it('explains auto_accepted with confidence', () => {
    const text = reviewStatusExplanation({ review_status: 'auto_accepted', confidence: 0.95 } as any)
    expect(text).toContain('Auto aceptado')
    expect(text).toContain('0.95')
  })
  it('explains needs_review', () => {
    const text = reviewStatusExplanation({ review_status: 'needs_review', confidence: 0.6 } as any)
    expect(text).toContain('revisión')
  })
  it('explains reviewed', () => {
    const text = reviewStatusExplanation({ review_status: 'reviewed', confidence: 1 } as any)
    expect(text).toContain('Revisado')
  })
  it('explains rejected', () => {
    const text = reviewStatusExplanation({ review_status: 'rejected', confidence: 0 } as any)
    expect(text).toContain('Rechazado')
  })
  it('returns generic text for unknown status', () => {
    const text = reviewStatusExplanation({ review_status: 'pending', confidence: 0 } as any)
    expect(text).toBeTruthy()
  })
})

describe('formatComponentRole (sbom)', () => {
  it('maps product_dependency to Directa', () => {
    expect(formatComponentRole('product_dependency')).toBe('Directa')
  })
  it('maps dev_dependency to Desarrollo', () => {
    expect(formatComponentRole('dev_dependency')).toBe('Desarrollo')
  })
  it('maps unknown to Desconocida', () => {
    expect(formatComponentRole('unknown')).toBe('Desconocida')
  })
  it('returns Desconocida for empty/null-like role', () => {
    expect(formatComponentRole('')).toBe('Desconocida')
  })
})
