import { describe, it, expect } from 'vitest'
import {
  mergeSeverity,
  buildOverviewTotals,
  buildTechniqueDistribution,
  buildRiskSources,
  buildSeverityTrend,
} from '../overviewSelectors'
import type { OverviewData } from '../overviewTypes'

const EMPTY_SEVERITY = { critical: 0, high: 0, medium: 0, low: 0, info: 0, negligible: 0 }

function emptyOverviewData(): OverviewData {
  return {
    overview: {
      totals: {
        sast_findings: 0,
        sca_findings: 0,
        secret_findings: 0,
        vulnerabilities: 0,
        fuzzing_crashes: 0,
        fuzzing_results: 0,
        hardening_results: 0,
        components: 0,
      },
      sast_by_severity: { ...EMPTY_SEVERITY },
      sca_by_severity: { ...EMPTY_SEVERITY },
    } as any,
    sast: null,
    sca: null,
    secrets: null,
    components: null,
    cveMonitor: null,
    fuzzing: null,
    hardening: null,
    securityAudit: null,
    scaPriority: [],
    sastCritical: [],
    fuzzingCrashes: [],
  }
}

function makeSastSummary(overrides: Record<string, any> = {}) {
  return {
    by_severity: { ...EMPTY_SEVERITY },
    totals: { findings: 0 },
    metrics: { new: 0, persistent: 0, fixed: 0 },
    trend: [],
    ...overrides,
  } as any
}

describe('mergeSeverity', () => {
  it('returns all zeros for empty data', () => {
    const result = mergeSeverity(emptyOverviewData())
    expect(result.critical).toBe(0)
    expect(result.high).toBe(0)
    expect(result.medium).toBe(0)
  })

  it('sums sast and sca critical counts', () => {
    const data = emptyOverviewData()
    data.sast = makeSastSummary({ by_severity: { ...EMPTY_SEVERITY, critical: 3, high: 2 } })
    data.sca = makeSastSummary({ by_severity: { ...EMPTY_SEVERITY, critical: 1, high: 5 } })
    const result = mergeSeverity(data)
    expect(result.critical).toBe(4)
    expect(result.high).toBe(7)
  })

  it('falls back to overview totals when sast/sca are null', () => {
    const data = emptyOverviewData()
    data.overview.sast_by_severity = { ...EMPTY_SEVERITY, critical: 7 }
    const result = mergeSeverity(data)
    expect(result.critical).toBe(7)
  })

  it('adds fuzzing total_crashes to critical', () => {
    const data = emptyOverviewData()
    data.fuzzing = {
      total_crashes: 5, total_harnesses: 3, successful_harnesses: 2,
      failed_harnesses: 1, persistent_synced: 0, total_corpus: 0,
      total_coverage_units: 0, tools: [],
    } as any
    const result = mergeSeverity(data)
    expect(result.critical).toBe(5)
  })
})

describe('buildOverviewTotals', () => {
  it('sums all finding types to totalFindings', () => {
    const data = emptyOverviewData()
    data.overview.totals = {
      ...data.overview.totals,
      sast_findings: 10, sca_findings: 5, secret_findings: 2, fuzzing_crashes: 1,
      hardening_results: 0, components: 0, vulnerabilities: 0, fuzzing_results: 0,
    }
    const totals = buildOverviewTotals(data)
    expect(totals.totalFindings).toBe(18)
  })

  it('returns zero totals for empty data', () => {
    const totals = buildOverviewTotals(emptyOverviewData())
    expect(totals.totalFindings).toBe(0)
    expect(totals.critical).toBe(0)
    expect(totals.fuzzingCrashes).toBe(0)
    expect(totals.componentsWithCve).toBe(0)
  })

  it('uses sast detailed metrics over overview when available', () => {
    const data = emptyOverviewData()
    data.sast = makeSastSummary({
      by_severity: { ...EMPTY_SEVERITY },
      totals: { findings: 42 },
      metrics: { new: 5, persistent: 3, fixed: 1 },
    })
    data.overview.totals = { ...data.overview.totals, sast_findings: 99 }
    const totals = buildOverviewTotals(data)
    expect(totals.newFindings).toBe(5)
  })

  it('adds hardening failed to totalFindings', () => {
    const data = emptyOverviewData()
    data.hardening = { failed: 3, score: 70, total_binaries: 10, passed: 7, tools: [] } as any
    const totals = buildOverviewTotals(data)
    expect(totals.totalFindings).toBe(3)
  })
})

describe('buildTechniqueDistribution', () => {
  it('returns empty array when all values are 0', () => {
    expect(buildTechniqueDistribution(emptyOverviewData())).toHaveLength(0)
  })

  it('includes only techniques with value > 0', () => {
    const data = emptyOverviewData()
    data.overview.totals = { ...data.overview.totals, sast_findings: 10 }
    const result = buildTechniqueDistribution(data)
    const keys = result.map((item) => item.key)
    expect(keys).toContain('sast')
    expect(keys).not.toContain('sca')
  })

  it('each item has key, label, value, and color', () => {
    const data = emptyOverviewData()
    data.overview.totals = { ...data.overview.totals, sast_findings: 5, sca_findings: 3 }
    const result = buildTechniqueDistribution(data)
    result.forEach((item) => {
      expect(item.key).toBeTruthy()
      expect(item.label).toBeTruthy()
      expect(typeof item.value).toBe('number')
      expect(item.color).toMatch(/^#/)
    })
  })
})

describe('buildRiskSources', () => {
  it('returns empty array for empty data', () => {
    expect(buildRiskSources(emptyOverviewData())).toHaveLength(0)
  })

  it('includes SCA findings with active (non-terminal) status', () => {
    const data = emptyOverviewData()
    data.scaPriority = [{
      id: 1, status: 'confirmed', reported_severity: 'critical',
      component: { name: 'lodash', version: '4.17.0' },
      vulnerability: { vulnerability_id: 'CVE-2021-1234', cvss_score: 9.8 },
    }] as any[]
    const result = buildRiskSources(data)
    expect(result.length).toBeGreaterThan(0)
    expect(result[0].kind).toBe('PKG')
  })

  it('excludes fixed SCA findings', () => {
    const data = emptyOverviewData()
    data.scaPriority = [{ id: 1, status: 'fixed', reported_severity: 'critical',
      component: { name: 'a', version: '1' },
      vulnerability: { vulnerability_id: 'CVE-1', cvss_score: 9 } }] as any[]
    expect(buildRiskSources(data)).toHaveLength(0)
  })

  it('excludes false_positive SCA findings', () => {
    const data = emptyOverviewData()
    data.scaPriority = [{ id: 1, status: 'false_positive', reported_severity: 'high',
      component: { name: 'b', version: '1' },
      vulnerability: { vulnerability_id: 'CVE-2', cvss_score: 7 } }] as any[]
    expect(buildRiskSources(data)).toHaveLength(0)
  })

  it('includes fuzzing crashes as CRASH kind', () => {
    const data = emptyOverviewData()
    data.fuzzingCrashes = [{ id: 1, harness_name: 'parse_buffer', crash_type: 'heap-overflow', sanitizer: 'ASAN' }] as any[]
    const result = buildRiskSources(data)
    expect(result.some((item) => item.kind === 'CRASH')).toBe(true)
  })

  it('includes active SAST critical findings as SAST kind', () => {
    const data = emptyOverviewData()
    data.sastCritical = [{ id: 1, status: 'new', rule_name: 'sql-injection',
      rule_id: 'SEC-001', cwe_ids: 'CWE-89', tool_name: 'codeql',
      severity: 'critical', security_severity: 9.0 }] as any[]
    const result = buildRiskSources(data)
    expect(result.some((item) => item.kind === 'SAST')).toBe(true)
  })

  it('limits results to 6 items', () => {
    const data = emptyOverviewData()
    data.scaPriority = Array.from({ length: 10 }, (_, i) => ({
      id: i, status: 'new', reported_severity: 'critical',
      component: { name: `pkg${i}`, version: '1.0' },
      vulnerability: { vulnerability_id: `CVE-${i}`, cvss_score: 9 },
    })) as any[]
    expect(buildRiskSources(data).length).toBeLessThanOrEqual(6)
  })

  it('includes hardening BIN item when failed > 0', () => {
    const data = emptyOverviewData()
    data.hardening = { failed: 5, score: 60, total_binaries: 10, passed: 5, tools: [] } as any
    const result = buildRiskSources(data)
    expect(result.some((item) => item.kind === 'BIN')).toBe(true)
  })

  it('does not include BIN item when failed is 0', () => {
    const data = emptyOverviewData()
    data.hardening = { failed: 0, score: 100, total_binaries: 5, passed: 5, tools: [] } as any
    expect(buildRiskSources(data).some((item) => item.kind === 'BIN')).toBe(false)
  })
})

describe('buildSeverityTrend', () => {
  it('returns single Actual point for empty data', () => {
    const trend = buildSeverityTrend(emptyOverviewData())
    expect(trend.labels).toHaveLength(1)
    expect(trend.labels[0]).toBe('Actual')
  })

  it('returns exactly 4 series', () => {
    const trend = buildSeverityTrend(emptyOverviewData())
    expect(trend.series).toHaveLength(4)
  })

  it('series keys are critical, high, medium, low', () => {
    const trend = buildSeverityTrend(emptyOverviewData())
    expect(trend.series.map((s) => s.key)).toEqual(['critical', 'high', 'medium', 'low'])
  })

  it('uses sast trend data when available', () => {
    const data = emptyOverviewData()
    data.sast = makeSastSummary({
      trend: [
        { date: '2024-01-01', execution_id: 'e1', build_number: 1, total: 10, critical: 2, high: 4 },
        { date: '2024-01-02', execution_id: 'e2', build_number: 2, total: 8, critical: 1, high: 3 },
      ],
    })
    const trend = buildSeverityTrend(data)
    expect(trend.labels.length).toBeGreaterThanOrEqual(1)
  })

  it('merges sast and sca trend data', () => {
    const data = emptyOverviewData()
    data.sast = makeSastSummary({
      trend: [{ date: '2024-01-01', execution_id: 'e1', build_number: 1, total: 5, critical: 1, high: 2 }],
    })
    data.sca = makeSastSummary({
      trend: [{ date: '2024-01-01', execution_id: 'e1', build_number: 1, total: 3, critical: 0, high: 1 }],
    })
    const trend = buildSeverityTrend(data)
    expect(trend.labels.length).toBeGreaterThanOrEqual(1)
  })

  it('point tooltips match label count', () => {
    const trend = buildSeverityTrend(emptyOverviewData())
    expect(trend.pointTooltips).toHaveLength(trend.labels.length)
  })

  it('each tooltip has title, value, and meta', () => {
    const trend = buildSeverityTrend(emptyOverviewData())
    trend.pointTooltips.forEach((tooltip) => {
      expect(tooltip.title).toBeTruthy()
      expect(tooltip.value).toBeTruthy()
      expect(tooltip.meta).toBeTruthy()
    })
  })

  it('limits to last 8 data points', () => {
    const data = emptyOverviewData()
    data.sast = makeSastSummary({
      trend: Array.from({ length: 12 }, (_, i) => ({
        date: `2024-01-${String(i + 1).padStart(2, '0')}`,
        execution_id: `e${i}`, build_number: i + 1, total: i, critical: 0, high: 0,
      })),
    })
    const trend = buildSeverityTrend(data)
    expect(trend.labels.length).toBeLessThanOrEqual(8)
  })
})
