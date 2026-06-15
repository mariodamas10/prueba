import { describe, it, expect } from 'vitest'
import { formatExecutionType } from '../executionLabels'

describe('formatExecutionType', () => {
  it('formats ci_pipeline', () => { expect(formatExecutionType('ci_pipeline')).toBe('Pipeline CI') })
  it('formats offline_reanalysis', () => { expect(formatExecutionType('offline_reanalysis')).toBe('Reanálisis offline') })
  it('formats manual_probe', () => { expect(formatExecutionType('manual_probe')).toBe('Ejecución manual') })
  it('returns - for null', () => { expect(formatExecutionType(null)).toBe('-') })
  it('returns - for undefined', () => { expect(formatExecutionType(undefined)).toBe('-') })
  it('returns - for unknown type', () => { expect(formatExecutionType('scheduled_run')).toBe('-') })
})
