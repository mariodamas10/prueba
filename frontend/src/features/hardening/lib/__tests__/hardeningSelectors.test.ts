import { describe, it, expect } from 'vitest'
import {
  formatPlatform,
  compactBinaryPath,
  controlRatio,
  scoreTone,
} from '../hardeningSelectors'

describe('formatPlatform', () => {
  it('replaces underscores with spaces', () => {
    expect(formatPlatform({ platform_type: 'linux_arm64' } as any)).toBe('linux arm64')
  })
  it('handles platform without underscores', () => {
    expect(formatPlatform({ platform_type: 'linux' } as any)).toBe('linux')
  })
  it('returns sin plataforma for null project', () => {
    expect(formatPlatform(null)).toBe('sin plataforma')
  })
  it('returns sin plataforma when platform_type is null', () => {
    expect(formatPlatform({ platform_type: null } as any)).toBe('sin plataforma')
  })
  it('returns sin plataforma when platform_type is undefined', () => {
    expect(formatPlatform({ platform_type: undefined } as any)).toBe('sin plataforma')
  })
})

describe('compactBinaryPath', () => {
  it('returns last 2 segments for deep path', () => {
    expect(compactBinaryPath('/usr/lib/firmware/module.ko')).toBe('firmware/module.ko')
  })
  it('returns full path when exactly 2 segments', () => {
    expect(compactBinaryPath('bin/app')).toBe('bin/app')
  })
  it('returns single segment unchanged', () => {
    expect(compactBinaryPath('app')).toBe('app')
  })
  it('handles paths with 3 segments', () => {
    expect(compactBinaryPath('a/b/c')).toBe('b/c')
  })
})

describe('controlRatio', () => {
  it('returns ratio string for present control', () => {
    const summary = { controls: { NX: { passing: 4, total: 5 } } } as any
    expect(controlRatio(summary, 'NX')).toBe('4/5')
  })
  it('returns 0/0 for missing control key', () => {
    const summary = { controls: {} } as any
    expect(controlRatio(summary, 'MISSING')).toBe('0/0')
  })
  it('returns 0/0 for null summary', () => {
    expect(controlRatio(null, 'NX')).toBe('0/0')
  })
})

describe('scoreTone', () => {
  it('returns ok for score 85', () => { expect(scoreTone(85)).toBe('ok') })
  it('returns ok for score 100', () => { expect(scoreTone(100)).toBe('ok') })
  it('returns warn for score 84', () => { expect(scoreTone(84)).toBe('warn') })
  it('returns warn for score 0', () => { expect(scoreTone(0)).toBe('warn') })
  it('returns warn for score 50', () => { expect(scoreTone(50)).toBe('warn') })
})
