import { describe, it, expect } from 'vitest'
import {
  formatScaAssessmentVerdict,
  formatScaAssessmentConfidence,
} from '../scaAssessmentPresentation'

describe('formatScaAssessmentVerdict', () => {
  it('maps probable_true_positive', () => {
    expect(formatScaAssessmentVerdict('probable_true_positive')).toBe('Probable verdadero positivo')
  })
  it('maps probable_false_positive', () => {
    expect(formatScaAssessmentVerdict('probable_false_positive')).toBe('Probable falso positivo')
  })
  it('returns manual review for any other value', () => {
    expect(formatScaAssessmentVerdict('requires_manual_review' as any)).toBe('Requiere revisión manual')
  })
  it('returns manual review for unknown value', () => {
    expect(formatScaAssessmentVerdict('unknown' as any)).toBe('Requiere revisión manual')
  })
})

describe('formatScaAssessmentConfidence', () => {
  it('maps high confidence', () => {
    expect(formatScaAssessmentConfidence('high')).toBe('alta')
  })
  it('maps medium confidence', () => {
    expect(formatScaAssessmentConfidence('medium')).toBe('media')
  })
  it('returns baja for low confidence', () => {
    expect(formatScaAssessmentConfidence('low')).toBe('baja')
  })
  it('returns baja for unknown value', () => {
    expect(formatScaAssessmentConfidence('unknown' as any)).toBe('baja')
  })
})
