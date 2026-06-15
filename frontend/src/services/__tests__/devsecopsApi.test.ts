import { vi, describe, it, expect, beforeEach } from 'vitest'

vi.mock('../apiClient', () => ({
  apiGet: vi.fn(),
  apiPost: vi.fn(),
  apiPatch: vi.fn(),
  apiPut: vi.fn(),
  apiDelete: vi.fn(),
  apiDownload: vi.fn(),
  apiDownloadPost: vi.fn(),
  apiUrl: vi.fn((path: string) => `http://localhost/api/v1${path}`),
}))

import {
  apiGet, apiPost, apiPatch, apiPut, apiDelete, apiDownload, apiDownloadPost, apiUrl,
} from '../apiClient'
import {
  listProjects,
  listProjectExecutions,
  getExecutionDetail,
  getLatestVulnerabilityBundle,
  getExecutionOverview,
  listPipelineJobs,
  listPipelineJobStatuses,
  triggerPipelineRun,
  getPipelineRunStatus,
  getPipelineBuildStatus,
  getSastSummary,
  listSastFindings,
  updateSastFindingTriage,
  getSastFindingHistory,
  getSastSourceEvidence,
  getSastAiRecommendation,
  generateSastAiRecommendation,
  getComponentInventorySummary,
  listComponents,
  listComponentInventory,
  listManualComponents,
  createManualComponent,
  checkManualComponentOverlap,
  updateManualComponent,
  deleteManualComponent,
  listScaFindings,
  getLatestCveMonitor,
  getCveMonitor,
  listCveMonitorExecutions,
  listCveMonitorAlerts,
  listSecurityAlerts,
  listNotificationEvents,
  notificationEventStreamUrl,
  getSecretSummary,
  listSecretFindings,
  updateSecretFindingTriage,
  getSecretFindingHistory,
  getScaSummary,
  getScaFinding,
  updateScaFindingTriage,
  getScaDeterministicAssessment,
  getScaFindingHistory,
  downloadScaReport,
  downloadSastReport,
  listDownloadableEvidence,
  downloadEvidence,
  downloadCveMonitorReport,
  getSecurityControlAudit,
  downloadSecurityControlAuditReport,
  listSecurityControlManualAssessments,
  saveSecurityControlManualAssessments,
  getHardeningSummary,
  listHardeningResults,
  getFuzzingSummary,
  listFuzzingResults,
  listFuzzingCrashes,
} from '../devsecopsApi'

const get = vi.mocked(apiGet)
const post = vi.mocked(apiPost)
const patch = vi.mocked(apiPatch)
const put = vi.mocked(apiPut)
const del = vi.mocked(apiDelete)
const download = vi.mocked(apiDownload)
const downloadPost = vi.mocked(apiDownloadPost)
const url = vi.mocked(apiUrl)

beforeEach(() => { vi.clearAllMocks() })

describe('listProjects', () => {
  it('calls apiGet /projects and returns result', async () => {
    get.mockResolvedValue([{ id: 'p1' }])
    const result = await listProjects()
    expect(get).toHaveBeenCalledWith('/projects', expect.objectContaining({ signal: undefined }))
    expect(result).toEqual([{ id: 'p1' }])
  })
  it('propagates non-abort errors', async () => {
    get.mockRejectedValue(new Error('net'))
    await expect(listProjects()).rejects.toThrow('net')
  })
  it('re-throws AbortError', async () => {
    const abort = new DOMException('aborted', 'AbortError')
    get.mockRejectedValue(abort)
    await expect(listProjects()).rejects.toBeInstanceOf(DOMException)
  })
  it('forwards signal option', async () => {
    get.mockResolvedValue([])
    const ctrl = new AbortController()
    await listProjects({ signal: ctrl.signal })
    expect(get).toHaveBeenCalledWith('/projects', expect.objectContaining({ signal: ctrl.signal }))
  })
})

describe('listProjectExecutions', () => {
  it('calls apiGet with project id in path', async () => {
    get.mockResolvedValue([{ id: 'e1' }])
    const result = await listProjectExecutions('p1')
    expect(get).toHaveBeenCalledWith('/projects/p1/executions', expect.anything())
    expect(result).toEqual([{ id: 'e1' }])
  })
})

describe('getExecutionDetail', () => {
  it('calls apiGet /executions/e1', async () => {
    get.mockResolvedValue({ id: 'e1', status: 'completed' })
    const result = await getExecutionDetail('e1')
    expect(get).toHaveBeenCalledWith('/executions/e1', expect.anything())
    expect(result).toMatchObject({ id: 'e1' })
  })
})

describe('getLatestVulnerabilityBundle', () => {
  it('calls apiGet with project id', async () => {
    get.mockResolvedValue({ id: 'vb1' })
    await getLatestVulnerabilityBundle('p1')
    expect(get).toHaveBeenCalledWith('/projects/p1/vulnerability-bundle/latest', expect.anything())
  })
  it('returns null when api returns null', async () => {
    get.mockResolvedValue(null)
    const result = await getLatestVulnerabilityBundle('p1')
    expect(result).toBeNull()
  })
})

describe('getExecutionOverview', () => {
  it('calls apiGet /executions/e1/summary', async () => {
    get.mockResolvedValue({ totals: {} })
    await getExecutionOverview('e1')
    expect(get).toHaveBeenCalledWith('/executions/e1/summary', expect.anything())
  })
})

describe('listPipelineJobs', () => {
  it('calls apiGet /pipeline/jobs', async () => {
    get.mockResolvedValue({ jobs: [] })
    const result = await listPipelineJobs()
    expect(get).toHaveBeenCalledWith('/pipeline/jobs', expect.anything())
    expect(result).toEqual({ jobs: [] })
  })
})

describe('listPipelineJobStatuses', () => {
  it('calls apiGet /pipeline/jobs/status', async () => {
    get.mockResolvedValue({ jobs: [{ key: 'SCAN' }] })
    const result = await listPipelineJobStatuses()
    expect(get).toHaveBeenCalledWith('/pipeline/jobs/status', expect.anything())
    expect(result.jobs).toHaveLength(1)
  })
})

describe('triggerPipelineRun', () => {
  it('calls apiPost /pipeline/runs with payload', async () => {
    post.mockResolvedValue({ queue_id: 42 })
    const payload = { job_key: 'SCAN_JOB', parameters: {} } as any
    const result = await triggerPipelineRun(payload)
    expect(post).toHaveBeenCalledWith('/pipeline/runs', payload, expect.anything())
    expect(result).toMatchObject({ queue_id: 42 })
  })
})

describe('getPipelineRunStatus', () => {
  it('calls apiGet with queue id in path', async () => {
    get.mockResolvedValue({ status: 'running' })
    await getPipelineRunStatus(42)
    expect(get).toHaveBeenCalledWith('/pipeline/runs/queue/42/status', expect.anything())
  })
})

describe('getPipelineBuildStatus', () => {
  it('calls apiGet with jobKey and buildNumber in path', async () => {
    get.mockResolvedValue({ status: 'success' })
    await getPipelineBuildStatus('SCAN_JOB' as any, 5)
    expect(get).toHaveBeenCalledWith('/pipeline/runs/SCAN_JOB/builds/5/status', expect.anything())
  })
})

describe('getSastSummary', () => {
  it('calls apiGet /executions/e1/sast/summary', async () => {
    get.mockResolvedValue({ totals: { findings: 0 } })
    await getSastSummary('e1')
    expect(get).toHaveBeenCalledWith('/executions/e1/sast/summary', expect.anything())
  })
})

describe('listSastFindings', () => {
  it('calls apiGet with filters as params', async () => {
    get.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 })
    const filters = { page: 2, page_size: 10, severity: 'critical' } as any
    await listSastFindings('e1', filters)
    expect(get).toHaveBeenCalledWith(
      '/executions/e1/findings/sast',
      expect.objectContaining({ params: filters }),
    )
  })
})

describe('updateSastFindingTriage', () => {
  it('calls apiPatch with finding id and triage payload', async () => {
    patch.mockResolvedValue({ id: 'f1', status: 'confirmed' })
    await updateSastFindingTriage('f1', { status: 'confirmed', comment: 'ok' })
    expect(patch).toHaveBeenCalledWith(
      '/executions/findings/sast/f1/triage',
      { status: 'confirmed', comment: 'ok' },
      expect.anything(),
    )
  })
})

describe('getSastFindingHistory', () => {
  it('calls apiGet with finding id in path', async () => {
    get.mockResolvedValue([{ id: 'h1' }])
    await getSastFindingHistory('f1')
    expect(get).toHaveBeenCalledWith('/executions/findings/sast/f1/history', expect.anything())
  })
})

describe('getSastSourceEvidence', () => {
  it('calls apiGet with finding and location ids', async () => {
    get.mockResolvedValue({ snippet: 'code' })
    await getSastSourceEvidence('f1', 'l1')
    expect(get).toHaveBeenCalledWith(
      '/executions/findings/sast/f1/locations/l1/source-evidence',
      expect.anything(),
    )
  })
})

describe('getSastAiRecommendation', () => {
  it('calls apiGet ai-recommendation endpoint', async () => {
    get.mockResolvedValue({ recommendation: 'fix it' })
    await getSastAiRecommendation('f1', 'l1')
    expect(get).toHaveBeenCalledWith(
      '/executions/findings/sast/f1/locations/l1/ai-recommendation',
      expect.anything(),
    )
  })
})

describe('generateSastAiRecommendation', () => {
  it('calls apiPost to generate ai recommendation', async () => {
    post.mockResolvedValue({ recommendation: 'generated' })
    await generateSastAiRecommendation('f1', 'l1')
    expect(post).toHaveBeenCalledWith(
      '/executions/findings/sast/f1/locations/l1/ai-recommendation',
      {},
      expect.anything(),
    )
  })
})

describe('getComponentInventorySummary', () => {
  it('calls apiGet /executions/e1/components/summary', async () => {
    get.mockResolvedValue({ total: 5 })
    await getComponentInventorySummary('e1')
    expect(get).toHaveBeenCalledWith('/executions/e1/components/summary', expect.anything())
  })
})

describe('listComponents', () => {
  it('calls apiGet /executions/e1/components with filters', async () => {
    get.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 })
    const filters = { page: 1, page_size: 20 } as any
    await listComponents('e1', filters)
    expect(get).toHaveBeenCalledWith(
      '/executions/e1/components',
      expect.objectContaining({ params: filters }),
    )
  })
})

describe('listComponentInventory', () => {
  it('calls apiGet /executions/e1/components/enriched', async () => {
    get.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 })
    await listComponentInventory('e1', { page: 1, page_size: 10 } as any)
    expect(get).toHaveBeenCalledWith('/executions/e1/components/enriched', expect.anything())
  })
})

describe('listManualComponents', () => {
  it('calls apiGet /projects/p1/manual-components', async () => {
    get.mockResolvedValue([{ id: 'm1' }])
    const result = await listManualComponents('p1')
    expect(get).toHaveBeenCalledWith('/projects/p1/manual-components', expect.anything())
    expect(result).toEqual([{ id: 'm1' }])
  })
})

describe('createManualComponent', () => {
  it('calls apiPost /projects/p1/manual-components with payload', async () => {
    post.mockResolvedValue({ id: 'm1', name: 'lib' })
    const payload = { name: 'lib', version: '1.0.0' } as any
    await createManualComponent('p1', payload)
    expect(post).toHaveBeenCalledWith('/projects/p1/manual-components', payload, expect.anything())
  })
})

describe('checkManualComponentOverlap', () => {
  it('calls apiPost /projects/p1/manual-components/overlap', async () => {
    post.mockResolvedValue({ exists: false, match_type: null })
    const payload = { name: 'lib' } as any
    await checkManualComponentOverlap('p1', payload)
    expect(post).toHaveBeenCalledWith(
      '/projects/p1/manual-components/overlap',
      payload,
      expect.anything(),
    )
  })
})

describe('updateManualComponent', () => {
  it('calls apiPatch /projects/p1/manual-components/c1', async () => {
    patch.mockResolvedValue({ id: 'c1', name: 'updated' })
    await updateManualComponent('p1', 'c1', { name: 'updated' } as any)
    expect(patch).toHaveBeenCalledWith(
      '/projects/p1/manual-components/c1',
      { name: 'updated' },
      expect.anything(),
    )
  })
})

describe('deleteManualComponent', () => {
  it('calls apiDelete /projects/p1/manual-components/c1', async () => {
    del.mockResolvedValue(undefined)
    await deleteManualComponent('p1', 'c1')
    expect(del).toHaveBeenCalledWith('/projects/p1/manual-components/c1', expect.anything())
  })
})

describe('listScaFindings', () => {
  it('calls apiGet /executions/e1/findings/sca with filters', async () => {
    get.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 })
    const filters = { page: 1, page_size: 20, severity: 'high' } as any
    await listScaFindings('e1', filters)
    expect(get).toHaveBeenCalledWith(
      '/executions/e1/findings/sca',
      expect.objectContaining({ params: filters }),
    )
  })
})

describe('getLatestCveMonitor', () => {
  it('calls apiGet /projects/p1/cve-monitor/latest', async () => {
    get.mockResolvedValue({ monitor_execution: {}, findings: { items: [] } })
    await getLatestCveMonitor('p1', { page: 1 } as any)
    expect(get).toHaveBeenCalledWith('/projects/p1/cve-monitor/latest', expect.anything())
  })
})

describe('getCveMonitor', () => {
  it('calls apiGet /projects/p1/cve-monitor/m1', async () => {
    get.mockResolvedValue({ monitor_execution: { id: 'm1' }, findings: { items: [] } })
    await getCveMonitor('p1', 'm1', { page: 1 } as any)
    expect(get).toHaveBeenCalledWith('/projects/p1/cve-monitor/m1', expect.anything())
  })
})

describe('listCveMonitorExecutions', () => {
  it('calls apiGet /projects/p1/cve-monitor/executions', async () => {
    get.mockResolvedValue([{ id: 'run1' }])
    await listCveMonitorExecutions('p1')
    expect(get).toHaveBeenCalledWith('/projects/p1/cve-monitor/executions', expect.anything())
  })
})

describe('listCveMonitorAlerts', () => {
  it('calls apiGet /projects/p1/cve-monitor/alerts', async () => {
    get.mockResolvedValue([])
    await listCveMonitorAlerts('p1')
    expect(get).toHaveBeenCalledWith('/projects/p1/cve-monitor/alerts', expect.anything())
  })
})

describe('listSecurityAlerts', () => {
  it('calls apiGet /notifications/security-alerts', async () => {
    get.mockResolvedValue([{ id: 'n1' }])
    await listSecurityAlerts()
    expect(get).toHaveBeenCalledWith('/notifications/security-alerts', expect.anything())
  })
})

describe('listNotificationEvents', () => {
  it('calls apiGet /notifications', async () => {
    get.mockResolvedValue([])
    await listNotificationEvents()
    expect(get).toHaveBeenCalledWith('/notifications', expect.anything())
  })
})

describe('notificationEventStreamUrl', () => {
  it('returns url for notification stream', () => {
    url.mockReturnValue('http://localhost/api/v1/notifications/stream')
    const result = notificationEventStreamUrl()
    expect(url).toHaveBeenCalledWith('/notifications/stream')
    expect(result).toContain('/notifications/stream')
  })
})

describe('getSecretSummary', () => {
  it('calls apiGet /executions/e1/secrets/summary', async () => {
    get.mockResolvedValue({ totals: { findings: 0 } })
    await getSecretSummary('e1')
    expect(get).toHaveBeenCalledWith('/executions/e1/secrets/summary', expect.anything())
  })
})

describe('listSecretFindings', () => {
  it('calls apiGet /executions/e1/findings/secrets with filters', async () => {
    get.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 })
    const filters = { page: 1, page_size: 20 } as any
    await listSecretFindings('e1', filters)
    expect(get).toHaveBeenCalledWith(
      '/executions/e1/findings/secrets',
      expect.objectContaining({ params: filters }),
    )
  })
})

describe('updateSecretFindingTriage', () => {
  it('calls apiPatch /executions/findings/secrets/f1/triage', async () => {
    patch.mockResolvedValue({ id: 'f1', status: 'confirmed' })
    await updateSecretFindingTriage('f1', { status: 'confirmed' })
    expect(patch).toHaveBeenCalledWith(
      '/executions/findings/secrets/f1/triage',
      { status: 'confirmed' },
      expect.anything(),
    )
  })
})

describe('getSecretFindingHistory', () => {
  it('calls apiGet /executions/findings/secrets/f1/history', async () => {
    get.mockResolvedValue([])
    await getSecretFindingHistory('f1')
    expect(get).toHaveBeenCalledWith('/executions/findings/secrets/f1/history', expect.anything())
  })
})

describe('getScaSummary', () => {
  it('calls apiGet /executions/e1/sca/summary', async () => {
    get.mockResolvedValue({ total: 0 })
    await getScaSummary('e1')
    expect(get).toHaveBeenCalledWith('/executions/e1/sca/summary', expect.anything())
  })
})

describe('getScaFinding', () => {
  it('calls apiGet /executions/findings/sca/f1', async () => {
    get.mockResolvedValue({ id: 'f1' })
    await getScaFinding('f1')
    expect(get).toHaveBeenCalledWith('/executions/findings/sca/f1', expect.anything())
  })
})

describe('updateScaFindingTriage', () => {
  it('calls apiPatch /executions/findings/sca/f1/triage', async () => {
    patch.mockResolvedValue({ id: 'f1', status: 'confirmed' })
    await updateScaFindingTriage('f1', { status: 'confirmed' })
    expect(patch).toHaveBeenCalledWith(
      '/executions/findings/sca/f1/triage',
      { status: 'confirmed' },
      expect.anything(),
    )
  })
})

describe('getScaDeterministicAssessment', () => {
  it('calls apiGet /executions/findings/sca/f1/deterministic-assessment', async () => {
    get.mockResolvedValue({ verdict: 'probable_true_positive' })
    await getScaDeterministicAssessment('f1')
    expect(get).toHaveBeenCalledWith(
      '/executions/findings/sca/f1/deterministic-assessment',
      expect.anything(),
    )
  })
})

describe('getScaFindingHistory', () => {
  it('calls apiGet /executions/findings/sca/f1/history', async () => {
    get.mockResolvedValue([{ id: 'h1' }])
    await getScaFindingHistory('f1')
    expect(get).toHaveBeenCalledWith('/executions/findings/sca/f1/history', expect.anything())
  })
})

describe('downloadScaReport', () => {
  it('calls apiDownload /executions/e1/reports/sca.pdf', async () => {
    download.mockResolvedValue({ blob: new Blob([]), filename: 'sca.pdf' })
    await downloadScaReport('e1')
    expect(download).toHaveBeenCalledWith('/executions/e1/reports/sca.pdf', expect.anything())
  })
})

describe('downloadSastReport', () => {
  it('calls apiDownload /executions/e1/reports/sast.pdf', async () => {
    download.mockResolvedValue({ blob: new Blob([]), filename: 'sast.pdf' })
    await downloadSastReport('e1')
    expect(download).toHaveBeenCalledWith('/executions/e1/reports/sast.pdf', expect.anything())
  })
})

describe('listDownloadableEvidence', () => {
  it('calls apiGet /executions/e1/evidence with technique param', async () => {
    get.mockResolvedValue([{ id: 'a1' }])
    await listDownloadableEvidence('e1', 'sast' as any)
    expect(get).toHaveBeenCalledWith(
      '/executions/e1/evidence',
      expect.objectContaining({ params: { technique: 'sast' } }),
    )
  })
})

describe('downloadEvidence', () => {
  it('calls apiDownload with technique in path', async () => {
    download.mockResolvedValue({ blob: new Blob([]), filename: 'evidence.json' })
    await downloadEvidence('e1', 'a1', 'sast' as any)
    expect(download).toHaveBeenCalledWith(
      expect.stringContaining('/executions/e1/evidence/a1'),
      expect.anything(),
    )
  })
})

describe('downloadCveMonitorReport', () => {
  it('uses latest path when no monitorExecutionId given', async () => {
    download.mockResolvedValue({ blob: new Blob([]), filename: 'report.pdf' })
    await downloadCveMonitorReport('p1')
    expect(download).toHaveBeenCalledWith(
      '/projects/p1/cve-monitor/latest/report.pdf',
      expect.anything(),
    )
  })
  it('uses specific monitor id in path when provided', async () => {
    download.mockResolvedValue({ blob: new Blob([]), filename: 'report.pdf' })
    await downloadCveMonitorReport('p1', 'm1')
    expect(download).toHaveBeenCalledWith(
      '/projects/p1/cve-monitor/m1/report.pdf',
      expect.anything(),
    )
  })
})

describe('getSecurityControlAudit', () => {
  it('calls apiGet /executions/e1/security-controls/audit', async () => {
    get.mockResolvedValue({ id: 'audit1', categories: [] })
    await getSecurityControlAudit('e1')
    expect(get).toHaveBeenCalledWith(
      '/executions/e1/security-controls/audit',
      expect.anything(),
    )
  })
})

describe('downloadSecurityControlAuditReport', () => {
  it('calls apiDownloadPost for audit report', async () => {
    downloadPost.mockResolvedValue({ blob: new Blob([]), filename: 'audit.pdf' })
    const payload = { overrides: [] } as any
    await downloadSecurityControlAuditReport('e1', payload)
    expect(downloadPost).toHaveBeenCalledWith(
      '/executions/e1/security-controls/audit/report.pdf',
      payload,
      expect.anything(),
    )
  })
})

describe('listSecurityControlManualAssessments', () => {
  it('calls apiGet /projects/p1/security-control-assessments', async () => {
    get.mockResolvedValue([{ control_id: 'c1', status: 'fulfilled' }])
    await listSecurityControlManualAssessments('p1')
    expect(get).toHaveBeenCalledWith(
      '/projects/p1/security-control-assessments',
      expect.anything(),
    )
  })
})

describe('saveSecurityControlManualAssessments', () => {
  it('calls apiPut /projects/p1/security-control-assessments', async () => {
    put.mockResolvedValue([{ control_id: 'c1' }])
    const assessments = [{ control_id: 'c1', status: 'fulfilled' }] as any
    await saveSecurityControlManualAssessments('p1', assessments)
    expect(put).toHaveBeenCalledWith(
      '/projects/p1/security-control-assessments',
      { assessments },
      expect.anything(),
    )
  })
})

describe('getHardeningSummary', () => {
  it('calls apiGet /executions/e1/hardening/summary', async () => {
    get.mockResolvedValue({ score: 85, total_binaries: 10 })
    await getHardeningSummary('e1')
    expect(get).toHaveBeenCalledWith('/executions/e1/hardening/summary', expect.anything())
  })
})

describe('listHardeningResults', () => {
  it('calls apiGet /executions/e1/hardening/results with filters', async () => {
    get.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 })
    await listHardeningResults('e1', { page: 1, page_size: 20 } as any)
    expect(get).toHaveBeenCalledWith('/executions/e1/hardening/results', expect.anything())
  })
})

describe('getFuzzingSummary', () => {
  it('calls apiGet /executions/e1/fuzzing/summary', async () => {
    get.mockResolvedValue({ total_crashes: 0 })
    await getFuzzingSummary('e1')
    expect(get).toHaveBeenCalledWith('/executions/e1/fuzzing/summary', expect.anything())
  })
})

describe('listFuzzingResults', () => {
  it('calls apiGet /executions/e1/fuzzing/results with filters', async () => {
    get.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 })
    await listFuzzingResults('e1', { page: 1, page_size: 20 } as any)
    expect(get).toHaveBeenCalledWith('/executions/e1/fuzzing/results', expect.anything())
  })
})

describe('listFuzzingCrashes', () => {
  it('calls apiGet /executions/e1/fuzzing/crashes with filters', async () => {
    get.mockResolvedValue({ items: [], total: 0, page: 1, page_size: 20 })
    await listFuzzingCrashes('e1', { page: 1, page_size: 20 })
    expect(get).toHaveBeenCalledWith('/executions/e1/fuzzing/crashes', expect.anything())
  })
})
