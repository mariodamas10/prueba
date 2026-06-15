import { describe, it, expect } from 'vitest'
import {
  applySecurityControlOverrides,
  buildAssessmentPayload,
  manualAssessmentsToOverrides,
  buildManualAssessmentPayload,
  flattenControls,
  statusLabel,
  statusTone,
  scoreTone,
} from '../securityAuditSelectors'
import type {
  SecurityControlAuditRead,
  SecurityControlCategoryRead,
  SecurityControlRead,
} from '../../../../types/api'

function ctrl(overrides: Partial<SecurityControlRead> = {}): SecurityControlRead {
  return {
    id: 'ctrl-1',
    title: 'Control 1',
    category_title: 'Category A',
    control_type: 'manual',
    status: 'not_evaluated',
    status_label: 'Sin evaluar',
    status_source: 'automatic',
    weight: 1,
    weight_key: 'medium',
    weight_label: 'Medio',
    score_points: 0,
    max_score_points: 1,
    frameworks: ['SSDF-PW'],
    reviewer_comment: null,
    reviewer: null,
    updated_at: '2024-01-01T00:00:00Z',
    ...overrides,
  } as SecurityControlRead
}

function cat(controls: SecurityControlRead[]): SecurityControlCategoryRead {
  return { id: 'cat-1', title: 'Category A', controls, summary: {} as any } as SecurityControlCategoryRead
}

function audit(categories: SecurityControlCategoryRead[]): SecurityControlAuditRead {
  return {
    execution_id: 'exec-1',
    project_name: 'Project 1',
    build_number: 1,
    generated_at: '2024-01-01T00:00:00Z',
    catalog_version: 'v4.0.0',
    scoring_model: 'test',
    categories,
    summary: {} as any,
    framework_summary: [],
    attention_points: [],
    executive_summary: '',
  }
}

describe('flattenControls', () => {
  it('returns all controls from all categories', () => {
    const c1 = ctrl({ id: 'c1' })
    const c2 = ctrl({ id: 'c2' })
    const result = flattenControls([cat([c1]), cat([c2])])
    expect(result).toHaveLength(2)
    expect(result.map((c) => c.id)).toEqual(['c1', 'c2'])
  })
  it('returns empty for empty categories', () => {
    expect(flattenControls([])).toHaveLength(0)
  })
  it('returns empty for categories with no controls', () => {
    expect(flattenControls([cat([])])).toHaveLength(0)
  })
})

describe('applySecurityControlOverrides', () => {
  it('returns audit unchanged when no overrides', () => {
    const a = audit([cat([ctrl()])])
    const result = applySecurityControlOverrides(a, {})
    expect(result.categories[0].controls[0].status).toBe('not_evaluated')
  })

  it('applies override status to manual control', () => {
    const c = ctrl({ id: 'ctrl-1', control_type: 'manual', status: 'not_evaluated', max_score_points: 1 })
    const a = audit([cat([c])])
    const result = applySecurityControlOverrides(a, {
      'ctrl-1': { control_id: 'ctrl-1', status: 'fulfilled', reviewer_comment: 'OK', reviewer: 'alice' },
    })
    expect(result.categories[0].controls[0].status).toBe('fulfilled')
    expect(result.categories[0].controls[0].reviewer).toBe('alice')
    expect(result.categories[0].controls[0].reviewer_comment).toBe('OK')
  })

  it('does not apply override to automatic controls', () => {
    const c = ctrl({ id: 'ctrl-1', control_type: 'automatic', status: 'fulfilled' })
    const a = audit([cat([c])])
    const result = applySecurityControlOverrides(a, {
      'ctrl-1': { control_id: 'ctrl-1', status: 'not_fulfilled', reviewer_comment: null, reviewer: null },
    })
    expect(result.categories[0].controls[0].status).toBe('fulfilled')
  })

  it('does not apply override to semiautomatic controls', () => {
    const c = ctrl({ id: 'ctrl-1', control_type: 'semiautomatic', status: 'partial' })
    const a = audit([cat([c])])
    const result = applySecurityControlOverrides(a, {
      'ctrl-1': { control_id: 'ctrl-1', status: 'fulfilled', reviewer_comment: null, reviewer: null },
    })
    expect(result.categories[0].controls[0].status).toBe('partial')
  })

  it('recalculates summary.fulfilled after override', () => {
    const c = ctrl({ id: 'c1', control_type: 'manual', status: 'not_evaluated', weight: 1, score_points: 0, max_score_points: 1 })
    const a = audit([cat([c])])
    const result = applySecurityControlOverrides(a, {
      'c1': { control_id: 'c1', status: 'fulfilled', reviewer_comment: null, reviewer: null },
    })
    expect(result.summary.fulfilled).toBe(1)
    expect(result.summary.not_evaluated).toBe(0)
  })

  it('sets score_points to 0 for not_applicable override', () => {
    const c = ctrl({ id: 'c1', control_type: 'manual', status: 'not_evaluated', weight: 1, score_points: 0, max_score_points: 1 })
    const a = audit([cat([c])])
    const result = applySecurityControlOverrides(a, {
      'c1': { control_id: 'c1', status: 'not_applicable', reviewer_comment: null, reviewer: null },
    })
    expect(result.categories[0].controls[0].score_points).toBe(0)
    expect(result.categories[0].controls[0].max_score_points).toBe(0)
  })

  it('recalculates framework_summary after override', () => {
    const c = ctrl({ id: 'c1', control_type: 'manual', status: 'not_evaluated', frameworks: ['SSDF-PW'], weight: 1, score_points: 0, max_score_points: 1 })
    const a = audit([cat([c])])
    const result = applySecurityControlOverrides(a, {
      'c1': { control_id: 'c1', status: 'fulfilled', reviewer_comment: null, reviewer: null },
    })
    const fw = result.framework_summary.find((f) => f.label.includes('SSDF'))
    expect(fw).toBeDefined()
    expect(fw?.score).toBe(100)
  })

  it('produces attention_points for unfulfilled controls', () => {
    const c = ctrl({ id: 'c1', control_type: 'manual', status: 'not_fulfilled', weight_key: 'high' })
    const a = audit([cat([c])])
    const result = applySecurityControlOverrides(a, {})
    expect(result.attention_points.length).toBeGreaterThan(0)
  })

  it('excludes not_applicable from attention_points', () => {
    const c = ctrl({ id: 'c1', control_type: 'automatic', status: 'not_applicable' })
    const a = audit([cat([c])])
    const result = applySecurityControlOverrides(a, {})
    expect(result.attention_points).toHaveLength(0)
  })

  it('produces executive_summary string', () => {
    const c = ctrl({ id: 'c1', control_type: 'manual', status: 'fulfilled', weight: 1, score_points: 1, max_score_points: 1 })
    const a = audit([cat([c])])
    const result = applySecurityControlOverrides(a, {})
    expect(typeof result.executive_summary).toBe('string')
    expect(result.executive_summary.length).toBeGreaterThan(0)
  })
})

describe('buildAssessmentPayload', () => {
  it('includes only manual controls', () => {
    const manual = ctrl({ id: 'm1', control_type: 'manual', status: 'fulfilled' })
    const automatic = ctrl({ id: 'a1', control_type: 'automatic', status: 'fulfilled' })
    const result = buildAssessmentPayload([cat([manual, automatic])])
    expect(result).toHaveLength(1)
    expect(result[0].control_id).toBe('m1')
  })
  it('maps status and reviewer_comment', () => {
    const c = ctrl({ id: 'm1', control_type: 'manual', status: 'partial', reviewer_comment: 'see note' })
    const result = buildAssessmentPayload([cat([c])])
    expect(result[0].status).toBe('partial')
    expect(result[0].reviewer_comment).toBe('see note')
  })
  it('returns empty for no manual controls', () => {
    const auto = ctrl({ id: 'a1', control_type: 'automatic' })
    expect(buildAssessmentPayload([cat([auto])])).toHaveLength(0)
  })
})

describe('manualAssessmentsToOverrides', () => {
  it('converts assessments to override map keyed by control_id', () => {
    const assessments = [{
      control_id: 'ctrl-1', status: 'partial',
      reviewer_comment: 'see note', reviewed_by: 'bob',
    }] as any[]
    const result = manualAssessmentsToOverrides(assessments)
    expect(result['ctrl-1'].status).toBe('partial')
    expect(result['ctrl-1'].reviewer).toBe('bob')
    expect(result['ctrl-1'].reviewer_comment).toBe('see note')
  })
  it('handles multiple assessments', () => {
    const assessments = [
      { control_id: 'c1', status: 'fulfilled', reviewer_comment: null, reviewed_by: 'alice' },
      { control_id: 'c2', status: 'not_fulfilled', reviewer_comment: 'broken', reviewed_by: 'bob' },
    ] as any[]
    const result = manualAssessmentsToOverrides(assessments)
    expect(Object.keys(result)).toHaveLength(2)
    expect(result['c2'].reviewer_comment).toBe('broken')
  })
  it('returns empty map for no assessments', () => {
    expect(manualAssessmentsToOverrides([])).toEqual({})
  })
})

describe('buildManualAssessmentPayload', () => {
  it('maps manual controls to payload format', () => {
    const c = ctrl({ id: 'm1', control_type: 'manual', status: 'not_fulfilled', reviewer_comment: 'needs work', reviewer: 'carol' })
    const result = buildManualAssessmentPayload([cat([c])])
    expect(result[0].control_id).toBe('m1')
    expect(result[0].reviewed_by).toBe('carol')
    expect(result[0].reviewer_comment).toBe('needs work')
    expect(result[0].status).toBe('not_fulfilled')
  })
  it('sets reviewer_comment to null when empty', () => {
    const c = ctrl({ id: 'm1', control_type: 'manual', reviewer_comment: null })
    const result = buildManualAssessmentPayload([cat([c])])
    expect(result[0].reviewer_comment).toBeNull()
  })
  it('sets reviewed_by to null when no reviewer', () => {
    const c = ctrl({ id: 'm1', control_type: 'manual', reviewer: null })
    const result = buildManualAssessmentPayload([cat([c])])
    expect(result[0].reviewed_by).toBeNull()
  })
})

describe('statusLabel', () => {
  it('maps fulfilled to Cumplido', () => { expect(statusLabel('fulfilled')).toBe('Cumplido') })
  it('maps partial to Parcial', () => { expect(statusLabel('partial')).toBe('Parcial') })
  it('maps not_fulfilled to No cumplido', () => { expect(statusLabel('not_fulfilled')).toBe('No cumplido') })
  it('maps not_evaluated to Sin evaluar', () => { expect(statusLabel('not_evaluated')).toBe('Sin evaluar') })
  it('maps not_applicable to No aplicable', () => { expect(statusLabel('not_applicable')).toBe('No aplicable') })
})

describe('statusTone', () => {
  it('returns ok for fulfilled', () => { expect(statusTone('fulfilled')).toBe('ok') })
  it('returns warn for partial', () => { expect(statusTone('partial')).toBe('warn') })
  it('returns bad for not_fulfilled', () => { expect(statusTone('not_fulfilled')).toBe('bad') })
  it('returns muted for not_evaluated', () => { expect(statusTone('not_evaluated')).toBe('muted') })
  it('returns muted for not_applicable', () => { expect(statusTone('not_applicable')).toBe('muted') })
})

describe('scoreTone', () => {
  it('returns ok for score >= 80', () => { expect(scoreTone(80)).toBe('ok') })
  it('returns ok for score 100', () => { expect(scoreTone(100)).toBe('ok') })
  it('returns warn for score 50-79', () => {
    expect(scoreTone(79)).toBe('warn')
    expect(scoreTone(50)).toBe('warn')
  })
  it('returns bad for score < 50', () => {
    expect(scoreTone(49)).toBe('bad')
    expect(scoreTone(0)).toBe('bad')
  })
})
