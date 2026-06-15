// @vitest-environment jsdom
import { describe, it, expect, vi, beforeEach } from 'vitest'
import {
  ApiError,
  appendQueryParams,
  apiUrl,
  apiGet,
  apiPost,
  apiPatch,
  apiDelete,
  apiPut,
  apiDownload,
} from '../apiClient'

describe('ApiError', () => {
  it('carries status, operation, and path', () => {
    const err = new ApiError(404, 'consultar', '/api/v1/projects/1')
    expect(err.status).toBe(404)
    expect(err.operation).toBe('consultar')
    expect(err.path).toBe('/api/v1/projects/1')
    expect(err instanceof Error).toBe(true)
  })

  it('generates 401 message mentioning permisos', () => {
    expect(new ApiError(401, 'consultar', '/path').message).toContain('permisos')
  })
  it('generates 403 message mentioning permisos', () => {
    expect(new ApiError(403, 'actualizar', '/path').message).toContain('permisos')
  })
  it('generates 404 message mentioning recurso', () => {
    expect(new ApiError(404, 'consultar', '/path').message).toContain('recurso')
  })
  it('generates 409 message mentioning cambio', () => {
    expect(new ApiError(409, 'actualizar', '/path').message).toContain('cambio')
  })
  it('generates 500 message mentioning servidor', () => {
    expect(new ApiError(500, 'consultar', '/path').message).toContain('servidor')
  })
  it('generates 503 message mentioning servidor', () => {
    expect(new ApiError(503, 'consultar', '/path').message).toContain('servidor')
  })
  it('generates generic message for 422', () => {
    const err = new ApiError(422, 'consultar', '/path')
    expect(err.message).toBeTruthy()
    expect(typeof err.message).toBe('string')
  })
  it('uses consultar wording for operation consultar in 422', () => {
    const err = new ApiError(422, 'consultar', '/path')
    expect(err.message).toContain('consultar')
  })
  it('uses actualizar wording for operation actualizar in 422', () => {
    const err = new ApiError(422, 'actualizar', '/path')
    expect(err.message).toContain('actualizar')
  })
})

describe('appendQueryParams', () => {
  it('appends string param', () => {
    const url = new URL('http://localhost/api')
    appendQueryParams(url, { q: 'test' })
    expect(url.searchParams.get('q')).toBe('test')
  })
  it('appends number param', () => {
    const url = new URL('http://localhost/api')
    appendQueryParams(url, { page: 2 })
    expect(url.searchParams.get('page')).toBe('2')
  })
  it('appends boolean true', () => {
    const url = new URL('http://localhost/api')
    appendQueryParams(url, { active: true })
    expect(url.searchParams.get('active')).toBe('true')
  })
  it('appends boolean false', () => {
    const url = new URL('http://localhost/api')
    appendQueryParams(url, { active: false })
    expect(url.searchParams.get('active')).toBe('false')
  })
  it('skips null values', () => {
    const url = new URL('http://localhost/api')
    appendQueryParams(url, { q: null })
    expect(url.searchParams.has('q')).toBe(false)
  })
  it('skips undefined values', () => {
    const url = new URL('http://localhost/api')
    appendQueryParams(url, { q: undefined })
    expect(url.searchParams.has('q')).toBe(false)
  })
  it('skips empty string values', () => {
    const url = new URL('http://localhost/api')
    appendQueryParams(url, { q: '' })
    expect(url.searchParams.has('q')).toBe(false)
  })
  it('appends multiple params at once', () => {
    const url = new URL('http://localhost/api')
    appendQueryParams(url, { a: '1', b: 2, c: true })
    expect(url.searchParams.get('a')).toBe('1')
    expect(url.searchParams.get('b')).toBe('2')
    expect(url.searchParams.get('c')).toBe('true')
  })
  it('returns the same URL object (mutates in place)', () => {
    const url = new URL('http://localhost/api')
    const result = appendQueryParams(url, { x: '1' })
    expect(result).toBe(url)
  })
})

describe('apiUrl', () => {
  it('combines base url with path', () => {
    const url = apiUrl('/projects/1')
    expect(url).toContain('/api/v1/projects/1')
  })
  it('returns a string', () => {
    expect(typeof apiUrl('/test')).toBe('string')
  })
})

describe('apiGet', () => {
  beforeEach(() => { vi.restoreAllMocks() })

  it('resolves with parsed JSON on 200', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      json: () => Promise.resolve({ id: 1, name: 'test' }),
    }))
    const result = await apiGet('/projects/1')
    expect(result).toEqual({ id: 1, name: 'test' })
  })

  it('throws ApiError with status on non-ok response', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 404 }))
    await expect(apiGet('/projects/999')).rejects.toThrow(ApiError)
    await expect(apiGet('/projects/999')).rejects.toMatchObject({ status: 404 })
  })

  it('passes Accept: application/json header', async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true, json: () => Promise.resolve({}),
    })
    vi.stubGlobal('fetch', mockFetch)
    await apiGet('/test')
    expect(mockFetch.mock.calls[0][1].headers.Accept).toBe('application/json')
  })

  it('appends query params to URL', async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true, json: () => Promise.resolve([]),
    })
    vi.stubGlobal('fetch', mockFetch)
    await apiGet('/items', { params: { page: 2, severity: 'critical' } })
    const calledUrl = mockFetch.mock.calls[0][0] as string
    expect(calledUrl).toContain('page=2')
    expect(calledUrl).toContain('severity=critical')
  })
})

describe('apiPost', () => {
  beforeEach(() => { vi.restoreAllMocks() })

  it('sends POST with JSON body', async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true, json: () => Promise.resolve({ id: 99 }),
    })
    vi.stubGlobal('fetch', mockFetch)
    const result = await apiPost('/items', { name: 'new item' })
    expect(result).toEqual({ id: 99 })
    expect(mockFetch.mock.calls[0][1].method).toBe('POST')
    expect(mockFetch.mock.calls[0][1].body).toBe('{"name":"new item"}')
  })

  it('throws ApiError on error response', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 422 }))
    await expect(apiPost('/items', {})).rejects.toThrow(ApiError)
  })
})

describe('apiPatch', () => {
  beforeEach(() => { vi.restoreAllMocks() })

  it('sends PATCH with JSON body', async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true, json: () => Promise.resolve({ updated: true }),
    })
    vi.stubGlobal('fetch', mockFetch)
    await apiPatch('/items/1', { status: 'fixed' })
    expect(mockFetch.mock.calls[0][1].method).toBe('PATCH')
  })

  it('throws ApiError on 409', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 409 }))
    await expect(apiPatch('/items/1', {})).rejects.toMatchObject({ status: 409 })
  })
})

describe('apiPut', () => {
  beforeEach(() => { vi.restoreAllMocks() })

  it('sends PUT with JSON body', async () => {
    const mockFetch = vi.fn().mockResolvedValue({
      ok: true, json: () => Promise.resolve({ ok: true }),
    })
    vi.stubGlobal('fetch', mockFetch)
    await apiPut('/items/1', { value: 42 })
    expect(mockFetch.mock.calls[0][1].method).toBe('PUT')
  })

  it('throws ApiError on 500', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 500 }))
    await expect(apiPut('/items/1', {})).rejects.toMatchObject({ status: 500 })
  })
})

describe('apiDelete', () => {
  beforeEach(() => { vi.restoreAllMocks() })

  it('sends DELETE request', async () => {
    const mockFetch = vi.fn().mockResolvedValue({ ok: true })
    vi.stubGlobal('fetch', mockFetch)
    await apiDelete('/items/1')
    expect(mockFetch.mock.calls[0][1].method).toBe('DELETE')
  })

  it('throws ApiError on error response', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 403 }))
    await expect(apiDelete('/items/1')).rejects.toThrow(ApiError)
  })
})

describe('apiDownload', () => {
  beforeEach(() => { vi.restoreAllMocks() })

  it('returns blob and filename from Content-Disposition', async () => {
    const mockBlob = new Blob(['%PDF-1.4'], { type: 'application/pdf' })
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      blob: () => Promise.resolve(mockBlob),
      headers: { get: (name: string) => name === 'Content-Disposition' ? 'attachment; filename="report.pdf"' : null },
    }))
    const result = await apiDownload('/reports/1.pdf')
    expect(result.filename).toBe('report.pdf')
    expect(result.blob).toBe(mockBlob)
  })

  it('returns null filename when Content-Disposition is absent', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      blob: () => Promise.resolve(new Blob([])),
      headers: { get: () => null },
    }))
    const result = await apiDownload('/reports/1.pdf')
    expect(result.filename).toBeNull()
  })

  it('throws ApiError when response is not ok', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({ ok: false, status: 404 }))
    await expect(apiDownload('/missing.pdf')).rejects.toThrow(ApiError)
  })

  it('extracts UTF-8 encoded filename from Content-Disposition', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue({
      ok: true,
      blob: () => Promise.resolve(new Blob([])),
      headers: { get: () => `attachment; filename*=UTF-8''reporte%20final.pdf` },
    }))
    const result = await apiDownload('/reports/1.pdf')
    expect(result.filename).toBe('reporte final.pdf')
  })
})
