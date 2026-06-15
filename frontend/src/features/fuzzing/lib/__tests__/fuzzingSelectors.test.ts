import { describe, it, expect } from 'vitest'
import {
  campaignHealth,
  campaignHealthLabel,
  completionPercent,
  syncPercent,
  formatExecRate,
  statusLabel,
  riskTone,
} from '../fuzzingSelectors'
import type { FuzzingSummary } from '../../../../types/api'

function summary(overrides: Partial<FuzzingSummary> = {}): FuzzingSummary {
  return {
    total_harnesses: 10,
    successful_harnesses: 8,
    failed_harnesses: 0,
    total_crashes: 0,
    persistent_synced: 5,
    total_corpus: 100,
    total_coverage_units: 5000,
    tools: ['libFuzzer'],
    ...overrides,
  } as unknown as FuzzingSummary
}

describe('campaignHealth', () => {
  it('returns critical when crashes > 0', () => {
    expect(campaignHealth(summary({ total_crashes: 2 }))).toBe('critical')
  })
  it('crashes takes priority over failed_harnesses', () => {
    expect(campaignHealth(summary({ total_crashes: 1, failed_harnesses: 2 }))).toBe('critical')
  })
  it('returns warn when failed_harnesses > 0 and no crashes', () => {
    expect(campaignHealth(summary({ failed_harnesses: 1 }))).toBe('warn')
  })
  it('returns ok with no issues', () => {
    expect(campaignHealth(summary())).toBe('ok')
  })
  it('returns ok for null summary', () => {
    expect(campaignHealth(null)).toBe('ok')
  })
})

describe('campaignHealthLabel', () => {
  it('returns crashes label for critical health', () => {
    expect(campaignHealthLabel(summary({ total_crashes: 1 }))).toBe('crashes detectados')
  })
  it('returns fallo label for warn health', () => {
    expect(campaignHealthLabel(summary({ failed_harnesses: 1 }))).toBe('campañas con fallo')
  })
  it('returns sin crashes for ok health', () => {
    expect(campaignHealthLabel(summary())).toBe('sin crashes')
  })
})

describe('completionPercent', () => {
  it('returns 0 when total_harnesses is 0', () => {
    expect(completionPercent(summary({ total_harnesses: 0 }))).toBe(0)
  })
  it('returns 0 for null summary', () => {
    expect(completionPercent(null)).toBe(0)
  })
  it('calculates percent rounded', () => {
    expect(completionPercent(summary({ total_harnesses: 10, successful_harnesses: 8 }))).toBe(80)
  })
  it('returns 100 when all successful', () => {
    expect(completionPercent(summary({ total_harnesses: 5, successful_harnesses: 5 }))).toBe(100)
  })
  it('rounds correctly', () => {
    expect(completionPercent(summary({ total_harnesses: 3, successful_harnesses: 1 }))).toBe(33)
  })
})

describe('syncPercent', () => {
  it('returns 0 for null summary', () => { expect(syncPercent(null)).toBe(0) })
  it('returns 0 when total_harnesses is 0', () => {
    expect(syncPercent(summary({ total_harnesses: 0, persistent_synced: 5 }))).toBe(0)
  })
  it('calculates sync percent', () => {
    expect(syncPercent(summary({ total_harnesses: 10, persistent_synced: 6 }))).toBe(60)
  })
})

describe('formatExecRate', () => {
  it('returns - for null', () => { expect(formatExecRate(null)).toBe('-') })
  it('returns - for undefined', () => { expect(formatExecRate(undefined)).toBe('-') })
  it('formats number with /s suffix', () => {
    const result = formatExecRate(1234)
    expect(result).toContain('/s')
  })
  it('formats 0 correctly', () => {
    expect(formatExecRate(0)).toContain('/s')
  })
})

describe('statusLabel', () => {
  it('maps success', () => { expect(statusLabel('success')).toBe('ok') })
  it('maps failed', () => { expect(statusLabel('failed')).toBe('fallo') })
  it('maps timeout', () => { expect(statusLabel('timeout')).toBe('timeout') })
  it('maps skipped', () => { expect(statusLabel('skipped')).toBe('omitido') })
  it('maps canceled', () => { expect(statusLabel('canceled')).toBe('cancelado') })
  it('maps running', () => { expect(statusLabel('running')).toBe('en curso') })
  it('maps queued', () => { expect(statusLabel('queued')).toBe('en cola') })
  it('maps unstable', () => { expect(statusLabel('unstable')).toBe('inestable') })
  it('returns unknown status unchanged', () => { expect(statusLabel('some_status')).toBe('some_status') })
})

describe('riskTone', () => {
  it('returns critical when crash_count > 0', () => {
    expect(riskTone({ crash_count: 3, status: 'success' } as any)).toBe('critical')
  })
  it('returns warn when status is not success and no crashes', () => {
    expect(riskTone({ crash_count: 0, status: 'failed' } as any)).toBe('warn')
  })
  it('returns warn for timeout', () => {
    expect(riskTone({ crash_count: 0, status: 'timeout' } as any)).toBe('warn')
  })
  it('returns ok when no crashes and status is success', () => {
    expect(riskTone({ crash_count: 0, status: 'success' } as any)).toBe('ok')
  })
})
