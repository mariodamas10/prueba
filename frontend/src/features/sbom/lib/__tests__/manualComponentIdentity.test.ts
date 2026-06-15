import { describe, it, expect } from 'vitest'
import {
  findManualComponentDuplicate,
  buildManualComponentIdentity,
} from '../manualComponentIdentity'
import type { ManualComponentPayload, ManualComponentRead } from '../../../../types/api'

function component(overrides: Partial<ManualComponentRead> = {}): ManualComponentRead {
  return {
    id: 'c1',
    project_id: 'project-1',
    name: '',
    version: null,
    purl: null,
    cpe: null,
    component_role: 'product_dependency',
    included_in_product_build: true,
    included_in_runtime_artifact: true,
    notes: null,
    enabled: true,
    created_by: null,
    created_at: '2024-01-01T00:00:00Z',
    updated_at: '2024-01-01T00:00:00Z',
    ...overrides,
  }
}

function payload(overrides: Partial<ManualComponentPayload> = {}): ManualComponentPayload {
  return {
    name: '',
    version: null,
    purl: null,
    cpe: null,
    component_role: 'product_dependency',
    included_in_product_build: true,
    included_in_runtime_artifact: true,
    notes: null,
    enabled: true,
    created_by: null,
    ...overrides,
  }
}

describe('buildManualComponentIdentity', () => {
  it('uses purl when present', () => {
    const c = payload({ purl: 'pkg:npm/lodash@4.17.21', name: 'lodash' })
    const result = buildManualComponentIdentity(c)
    expect(result?.type).toBe('purl')
    expect(result?.value).toBe('pkg:npm/lodash@4.17.21')
  })

  it('normalizes purl to lowercase and strips query/fragment', () => {
    const c = payload({ purl: 'pkg:NPM/Lodash@4.17.21?vcs_url=git#README' })
    const result = buildManualComponentIdentity(c)
    expect(result?.type).toBe('purl')
    expect(result?.value).toBe('pkg:npm/lodash@4.17.21')
  })

  it('falls back to cpe when purl is absent', () => {
    const c = payload({ cpe: 'cpe:/a:openssl:openssl:1.0.2', name: 'openssl', version: '1.0.2' })
    const result = buildManualComponentIdentity(c)
    expect(result?.type).toBe('cpe')
    expect(result?.value).toBe('cpe:/a:openssl:openssl:1.0.2')
  })

  it('normalizes cpe to lowercase', () => {
    const c = payload({ cpe: 'CPE:/A:OpenSSL:OpenSSL:1.0.2' })
    const result = buildManualComponentIdentity(c)
    expect(result?.type).toBe('cpe')
    expect(result?.value).toBe('cpe:/a:openssl:openssl:1.0.2')
  })

  it('uses name_version when no purl or cpe', () => {
    const c = payload({ name: 'mylib', version: '2.0.0' })
    const result = buildManualComponentIdentity(c)
    expect(result?.type).toBe('name_version')
    expect(result?.value).toBe('mylib@2.0.0')
  })

  it('uses unknown as version when version is null', () => {
    const c = payload({ name: 'mylib' })
    const result = buildManualComponentIdentity(c)
    expect(result?.value).toBe('mylib@unknown')
  })

  it('returns null when all fields are empty', () => {
    const c = payload()
    const result = buildManualComponentIdentity(c)
    expect(result).toBeNull()
  })

  it('strips surrounding quotes from purl', () => {
    const c = payload({ purl: '"pkg:npm/lodash@4"' })
    const result = buildManualComponentIdentity(c)
    expect(result?.value).toBe('pkg:npm/lodash@4')
  })
})

describe('findManualComponentDuplicate', () => {
  it('returns null when no components match', () => {
    const candidate = payload({ purl: 'pkg:npm/lodash@4' })
    const components = [component({ id: 'c2', purl: 'pkg:npm/other@1' })]
    expect(findManualComponentDuplicate(candidate, components, null)).toBeNull()
  })

  it('finds duplicate by purl', () => {
    const candidate = payload({ purl: 'pkg:npm/lodash@4' })
    const components = [component({ id: 'c2', purl: 'pkg:npm/lodash@4' })]
    const result = findManualComponentDuplicate(candidate, components, null)
    expect(result?.component.id).toBe('c2')
    expect(result?.matchType).toBe('purl')
  })

  it('excludes the component with excludeComponentId', () => {
    const candidate = payload({ purl: 'pkg:npm/lodash@4' })
    const components = [component({ id: 'c2', purl: 'pkg:npm/lodash@4' })]
    const result = findManualComponentDuplicate(candidate, components, 'c2')
    expect(result).toBeNull()
  })

  it('finds duplicate by cpe when purl is absent', () => {
    const candidate = payload({ cpe: 'cpe:/a:openssl:openssl:1.0' })
    const components = [component({ id: 'c2', cpe: 'cpe:/a:openssl:openssl:1.0' })]
    const result = findManualComponentDuplicate(candidate, components, null)
    expect(result?.matchType).toBe('cpe')
  })

  it('finds duplicate by name_version when no purl or cpe', () => {
    const candidate = payload({ name: 'mylib', version: '1.0' })
    const components = [component({ id: 'c2', name: 'mylib', version: '1.0' })]
    const result = findManualComponentDuplicate(candidate, components, null)
    expect(result?.matchType).toBe('name_version')
  })

  it('returns null when components list is empty', () => {
    const candidate = payload({ purl: 'pkg:npm/x@1' })
    expect(findManualComponentDuplicate(candidate, [], null)).toBeNull()
  })

  it('returns null when payload has no identity', () => {
    const candidate = payload()
    const components = [component({ id: 'c2' })]
    expect(findManualComponentDuplicate(candidate, components, null)).toBeNull()
  })
})
