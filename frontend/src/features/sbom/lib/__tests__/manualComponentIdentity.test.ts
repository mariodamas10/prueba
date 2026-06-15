import { describe, it, expect } from 'vitest'
import {
  findManualComponentDuplicate,
  buildManualComponentIdentity,
} from '../manualComponentIdentity'
import type { ManualComponentPayload, ManualComponentRead } from '../../../../types/api'

function component(overrides: Partial<ManualComponentRead> = {}): ManualComponentRead {
  return {
    id: 'c1', name: null, version: null, purl: null, cpe: null,
    created_at: '2024-01-01T00:00:00Z',
    ...overrides,
  } as ManualComponentRead
}

describe('buildManualComponentIdentity', () => {
  it('uses purl when present', () => {
    const c: ManualComponentPayload = { purl: 'pkg:npm/lodash@4.17.21', cpe: null, name: 'lodash', version: null, description: null }
    const result = buildManualComponentIdentity(c)
    expect(result?.type).toBe('purl')
    expect(result?.value).toBe('pkg:npm/lodash@4.17.21')
  })

  it('normalizes purl to lowercase and strips query/fragment', () => {
    const c: ManualComponentPayload = { purl: 'pkg:NPM/Lodash@4.17.21?vcs_url=git#README', cpe: null, name: null, version: null, description: null }
    const result = buildManualComponentIdentity(c)
    expect(result?.type).toBe('purl')
    expect(result?.value).toBe('pkg:npm/lodash@4.17.21')
  })

  it('falls back to cpe when purl is absent', () => {
    const c: ManualComponentPayload = { purl: null, cpe: 'cpe:/a:openssl:openssl:1.0.2', name: 'openssl', version: '1.0.2', description: null }
    const result = buildManualComponentIdentity(c)
    expect(result?.type).toBe('cpe')
    expect(result?.value).toBe('cpe:/a:openssl:openssl:1.0.2')
  })

  it('normalizes cpe to lowercase', () => {
    const c: ManualComponentPayload = { purl: null, cpe: 'CPE:/A:OpenSSL:OpenSSL:1.0.2', name: null, version: null, description: null }
    const result = buildManualComponentIdentity(c)
    expect(result?.type).toBe('cpe')
    expect(result?.value).toBe('cpe:/a:openssl:openssl:1.0.2')
  })

  it('uses name_version when no purl or cpe', () => {
    const c: ManualComponentPayload = { purl: null, cpe: null, name: 'mylib', version: '2.0.0', description: null }
    const result = buildManualComponentIdentity(c)
    expect(result?.type).toBe('name_version')
    expect(result?.value).toBe('mylib@2.0.0')
  })

  it('uses unknown as version when version is null', () => {
    const c: ManualComponentPayload = { purl: null, cpe: null, name: 'mylib', version: null, description: null }
    const result = buildManualComponentIdentity(c)
    expect(result?.value).toBe('mylib@unknown')
  })

  it('returns null when all fields are empty', () => {
    const c: ManualComponentPayload = { purl: null, cpe: null, name: null, version: null, description: null }
    const result = buildManualComponentIdentity(c)
    expect(result).toBeNull()
  })

  it('strips surrounding quotes from purl', () => {
    const c: ManualComponentPayload = { purl: '"pkg:npm/lodash@4"', cpe: null, name: null, version: null, description: null }
    const result = buildManualComponentIdentity(c)
    expect(result?.value).toBe('pkg:npm/lodash@4')
  })
})

describe('findManualComponentDuplicate', () => {
  it('returns null when no components match', () => {
    const payload: ManualComponentPayload = { purl: 'pkg:npm/lodash@4', cpe: null, name: null, version: null, description: null }
    const components = [component({ id: 'c2', purl: 'pkg:npm/other@1' } as any)]
    expect(findManualComponentDuplicate(payload, components, null)).toBeNull()
  })

  it('finds duplicate by purl', () => {
    const payload: ManualComponentPayload = { purl: 'pkg:npm/lodash@4', cpe: null, name: null, version: null, description: null }
    const components = [component({ id: 'c2', purl: 'pkg:npm/lodash@4' } as any)]
    const result = findManualComponentDuplicate(payload, components, null)
    expect(result?.component.id).toBe('c2')
    expect(result?.matchType).toBe('purl')
  })

  it('excludes the component with excludeComponentId', () => {
    const payload: ManualComponentPayload = { purl: 'pkg:npm/lodash@4', cpe: null, name: null, version: null, description: null }
    const components = [component({ id: 'c2', purl: 'pkg:npm/lodash@4' } as any)]
    const result = findManualComponentDuplicate(payload, components, 'c2')
    expect(result).toBeNull()
  })

  it('finds duplicate by cpe when purl is absent', () => {
    const payload: ManualComponentPayload = { purl: null, cpe: 'cpe:/a:openssl:openssl:1.0', name: null, version: null, description: null }
    const components = [component({ id: 'c2', cpe: 'cpe:/a:openssl:openssl:1.0', purl: null } as any)]
    const result = findManualComponentDuplicate(payload, components, null)
    expect(result?.matchType).toBe('cpe')
  })

  it('finds duplicate by name_version when no purl or cpe', () => {
    const payload: ManualComponentPayload = { purl: null, cpe: null, name: 'mylib', version: '1.0', description: null }
    const components = [component({ id: 'c2', purl: null, cpe: null, name: 'mylib', version: '1.0' } as any)]
    const result = findManualComponentDuplicate(payload, components, null)
    expect(result?.matchType).toBe('name_version')
  })

  it('returns null when components list is empty', () => {
    const payload: ManualComponentPayload = { purl: 'pkg:npm/x@1', cpe: null, name: null, version: null, description: null }
    expect(findManualComponentDuplicate(payload, [], null)).toBeNull()
  })

  it('returns null when payload has no identity (all null)', () => {
    const payload: ManualComponentPayload = { purl: null, cpe: null, name: null, version: null, description: null }
    const components = [component({ id: 'c2' })]
    expect(findManualComponentDuplicate(payload, components, null)).toBeNull()
  })
})
