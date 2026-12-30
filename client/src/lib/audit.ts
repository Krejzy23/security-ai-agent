import { assetPreviewSchema, type AssetReview } from '@appsec/shared';
import { workflowExportSchema, ciHistorySchema, ciRecordSchema, type CiWorkflowInput, type CiResult } from '@appsec/shared';
import { inventoryRefSchema, dependencySnapshotSchema } from '@appsec/shared';
import { networkRefSchema, networkInputSchema, type NetworkInput } from '@appsec/shared';
import { ciAttemptCheckSchema, ciInspectionSchema, type CiInspectionInput } from '@appsec/shared';
import { pdfCommentarySchema,pdfContentSchema,type PdfOptions } from '@appsec/shared';
import { z } from 'zod';
import { gateOverviewSchema, policyPreviewSchema, type GateHistoryFilter, type SecurityPolicyConfig, securityPolicySchema, policyHistorySchema, scanGateSchema, gateHistorySchema, gateEvaluationSchema, type SecurityPolicyInput } from '@appsec/shared';
import { cveMonitorSchema, cveScheduleSchema, type CveScheduleInput } from '@appsec/shared';
import { vulnerabilityInventorySchema, vulnerabilityDetailSchema, workflowSchema, bulkWorkflowResultSchema, assetRiskSchema, type WorkflowInput, type BulkWorkflowInput, type AssetCriticality, comparisonResolutionSchema, type ComparisonResolveInput } from '@appsec/shared';
import { feedbackDetailSchema, errorResponseSchema, projectSchema, scanSchema, scanDetailSchema, findingSchema, scannerIdSchema, aiActionSchema, aiSettingsSchema, aiUsageSchema, memoryEntrySchema, evaluationSchema, reportSummarySchema, comparisonScanOptionsSchema, projectTrendSchema, zapSessionSchema } from '@appsec/shared';
import type { ScannerId, AiProviderId, AiTool, RemoteZapInput } from '@appsec/shared';
import type { findingReviewSchema, aiFeedbackSchema, projectNoteSchema, testObservationSchema } from '@appsec/shared';

let token: Promise<string> | undefined;
async function session() {
  token ??= fetch('/api/session', { headers: { 'X-AppSec-Client': '1' }, cache: 'no-store' }).then(async res => {
    if (!res.ok) throw new Error('Local session unavailable');
    return z.object({ data: z.object({ token: z.string() }) }).parse(await res.json()).data.token;
  }).catch(error => { token = undefined; throw error; });
  return token;
}

async function request(path: string, method = 'GET', body?: unknown, signal?: AbortSignal, retry = true): Promise<Response> {
  const res = await fetch('/api' + path, {
    method, signal, cache: 'no-store',
    headers: { Authorization: `Bearer ${await session()}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401 && retry) { token = undefined; return request(path, method, body, signal, false); }
  if (!res.ok) {
    const parsed = errorResponseSchema.safeParse(await res.json().catch(() => null));
    throw new Error(parsed.success ? parsed.data.error.message : 'Local API request failed');
  }
  return res;
}
async function data<T>(path: string, schema: z.ZodType<T>, method = 'GET', body?: unknown, signal?:AbortSignal) {
  return z.object({ data: schema }).parse(await (await request(path, method, body, signal)).json()).data;
}
export const networkApi = {
  list: (projectId: string) => data('/projects/' + projectId + '/network', z.array(networkRefSchema)),
  save: (projectId: string, metrics: NetworkInput) =>
    data('/projects/' + projectId + '/network', networkRefSchema, 'POST', metrics),
  get: (projectId: string, id: string) => data('/projects/' + projectId + '/network/' + id, networkInputSchema),
  remove: (projectId: string, id: string) => data('/projects/' + projectId + '/network/' + id, z.object({ id: z.uuid() }), 'DELETE'),
};

export const dependencyApi = {
  history: (projectId: string) => data('/projects/' + projectId + '/dependencies', z.array(inventoryRefSchema)),
  snapshot: (projectId: string, scanId: string) => data('/projects/' + projectId + '/dependencies/' + scanId, dependencySnapshotSchema),
  download: async (projectId: string, scanId: string) => {
    const response = await request('/projects/' + projectId + '/dependencies/' + scanId + '?format=cyclonedx');
    const url = URL.createObjectURL(await response.blob());
    const link = document.createElement('a');
    link.href = url;
    link.download = 'sbom-' + scanId + '.cdx.json';
    link.click();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
};

export const auditApi = {
  approvalSettings: () => data('/projects/approvals', z.object({ enabled: z.boolean() })),
  preview: (target: AssetReview) => data('/projects/preview', assetPreviewSchema, 'POST', target),
  approve: (preview: AssetPreview) => data('/projects/approve', projectSchema, 'POST', { reviewId: preview.reviewId, authorized: true }),
  revoke: (id: string) => data('/projects/' + id + '/revoke', z.object({ revoked: z.literal(true) }), 'POST', { confirmed: true }),
  projects: () => data('/projects', z.array(projectSchema)),
  scanners: () => data('/scanners', z.array(scannerSchema)),
  zapSession: () => data('/scanners/zap/session', zapSessionSchema),
  resetZapSession: () => data('/scanners/zap/session/reset', zapSessionSchema, 'POST', { confirmed: true }),
  register: (name: string, path: string) => data('/projects', projectSchema, 'POST', { name, path, authorized: true }),
  registerGitHub: (name: string, repository: string, branch: string) => data('/projects', projectSchema, 'POST', { name, sourceType: 'github', repository, branch, authorized: true }),
  scans: () => data('/scans', z.array(scanSchema)),
  scan: (id: string) => data(`/scans/${id}`, scanDetailSchema),
  start: (projectId: string, scanners: ScannerId[], networkConsent: boolean, githubConsent = false, branch?: string, labConsent = false, activeConsent = false, remoteZap?: RemoteZapInput, retestOf?: string) => data('/scans', z.object({ id: z.string() }), 'POST', { projectId, scanners, networkConsent, githubConsent, retestOf, labConsent, activeConsent, ...(remoteZap ? { remoteZap } : {}), ...(branch !== undefined ? { branch } : {}) }),
  findings: (id: string) => data(`/scans/${id}/findings`, z.array(findingSchema)),
  cancel: (id: string) => data(`/scans/${id}/cancel`, scanDetailSchema, 'POST', {}),
  remove: (id: string) => data(`/scans/${id}`, z.object({ id: z.string() }), 'DELETE'),
};
export const aiApi = {
  pair: (labelId: string) => data('/ai/pairs', z.array(aiActionSchema), 'POST', { labelId }),
  settings: () => data('/ai/settings', aiSettingsSchema),
  actions: (scanId: string) => data(`/ai/scans/${scanId}`, z.array(aiActionSchema)),
  usage: (scanId: string) => data(`/ai/scans/${scanId}/usage`, aiUsageSchema),
  draft: (scanId: string, findingId: string, provider: AiProviderId, useMemory = false) => data('/ai/drafts', aiActionSchema, 'POST', { scanId, findingId, provider, useMemory }),
  approve: (id: string, cloudConsent: boolean, paidConsent: boolean) => data(`/ai/actions/${id}/approve`, aiActionSchema, 'POST', { approved: true, cloudConsent, paidConsent }),
  reject: (id: string) => data(`/ai/actions/${id}/reject`, aiActionSchema, 'POST', {}),
  tool: (id: string, tool: AiTool) => data(`/ai/actions/${id}/tool`, aiActionSchema, 'POST', { approved: true, tool }),
};
export const memoryApi = {
  feedbackDetail: (id: string) => data(`/memory/feedback/${id}`, feedbackDetailSchema),
  entries: (projectId: string, offset = 0) => data(`/memory/projects/${projectId}?offset=${offset}`, z.array(memoryEntrySchema)),
  evaluation: (projectId: string) => data(`/memory/projects/${projectId}/evaluation`, evaluationSchema),
  review: (input: z.input<typeof findingReviewSchema>) => data('/memory/reviews', memoryEntrySchema, 'POST', input),
  feedback: (input: z.input<typeof aiFeedbackSchema>) => data('/memory/feedback', memoryEntrySchema, 'POST', input),
  note: (input: z.input<typeof projectNoteSchema>) => data('/memory/notes', memoryEntrySchema, 'POST', input),
  test: (input: z.input<typeof testObservationSchema>) => data('/memory/tests', memoryEntrySchema, 'POST', input),
  revoke: (id: string) => data(`/memory/entries/${id}/revoke`, memoryEntrySchema, 'POST', {}),
};
export const reportApi = {
  pdfSummary: (id:string,options:PdfOptions,baselineId:string|undefined,previous:number[]|undefined,signal:AbortSignal) =>
    data('/scans/'+id+'/report/pdf-summary', pdfCommentarySchema, 'POST', {options,baselineId,previous,approved:true}, signal),
  pdf: (id:string,options:PdfOptions,baselineId?:string) =>
    data('/scans/'+id+'/report/pdf',pdfContentSchema,'POST',{options,baselineId}),
  trend: (projectId: string) => data(`/projects/${projectId}/trend`, projectTrendSchema),
  summary: (scanId: string, baselineScanId?: string) => data(`/scans/${scanId}/report${baselineScanId ? `?baseline=${encodeURIComponent(baselineScanId)}` : ''}`, reportSummarySchema),
  comparisonOptions: (scanId: string) => data(`/scans/${scanId}/report/comparison-options`, comparisonScanOptionsSchema),
  resolution: (scanId: string, baselineScanId?: string) => data(`/scans/${scanId}/report/resolution${baselineScanId ? `?baseline=${encodeURIComponent(baselineScanId)}` : ''}`, comparisonResolutionSchema),
  resolve: (scanId: string, input: ComparisonResolveInput) => data(`/scans/${scanId}/report/resolution`, comparisonResolutionSchema, 'POST', input),
  download: async (scanId: string, format: 'json' | 'markdown', baselineScanId?: string) => {
    const response = await request(`/scans/${scanId}/report/export?format=${format}${baselineScanId ? `&baseline=${encodeURIComponent(baselineScanId)}` : ''}`);
    const url = URL.createObjectURL(await response.blob());
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `appsec-scan-${scanId}${baselineScanId ? `-vs-${baselineScanId}` : ''}.${format === 'json' ? 'json' : 'md'}`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  },
};
export type AssetPreview = z.infer<typeof assetPreviewSchema>;
export type Project = z.infer<typeof projectSchema>;
export type Scan = z.infer<typeof scanSchema>;
export type ScanDetail = z.infer<typeof scanDetailSchema>;
export type Finding = z.infer<typeof findingSchema>;
const scannerSchema = z.object({ id: scannerIdSchema, available: z.boolean(), version: z.string().nullable(), reason: z.string().nullable(), networkRequired: z.boolean() });
export type Scanner = z.infer<typeof scannerSchema>;

export async function watchScan(id: string, signal: AbortSignal, onScan: (scan: ScanDetail) => void) {
  const res = await request(`/scans/${id}/events`, 'GET', undefined, signal);
  if (!res.body) throw new Error('Scan progress unavailable');
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += value;
      const events = buffer.split('\n\n');
      buffer = events.pop() ?? '';
      for (const event of events) {
        if (event.startsWith('data: ')) onScan(scanDetailSchema.parse(JSON.parse(event.slice(6))));
      }
    }
  } finally { await reader.cancel().catch(() => undefined); }
}

export const vulnerabilityApi = {
  inventory: () => data('/vulnerabilities?plan=npm', vulnerabilityInventorySchema),
  detail: (id: string, historyOffset = 0, retestOffset = 0) => data(`/vulnerabilities/${id}/detail?historyOffset=${historyOffset}&retestOffset=${retestOffset}`, vulnerabilityDetailSchema),
  bulk: (input: BulkWorkflowInput) => data('/vulnerabilities/bulk', bulkWorkflowResultSchema, 'POST', input),
  setCriticality: (projectId: string, criticality: AssetCriticality) => data(`/vulnerabilities/assets/${projectId}`, assetRiskSchema, 'PUT', { criticality }),
  update: (id: string, workflow: WorkflowInput) => data(`/vulnerabilities/${id}`, workflowSchema, 'PUT', workflow),
};

const unreadCveSchema = z.object({ unread: z.number().int().nonnegative() });
export const cveApi = {
  inbox: (alertOffset = 0, runOffset = 0) => data(`/cve-monitor?alertOffset=${alertOffset}&runOffset=${runOffset}`, cveMonitorSchema),
  unread: () => data('/cve-monitor/unread', unreadCveSchema),
  enable: (input: CveScheduleInput) => data('/cve-monitor/schedules', cveScheduleSchema, 'POST', input),
  pause: (id: string) => data(`/cve-monitor/schedules/${id}/pause`, cveScheduleSchema, 'POST', {}),
  read: (id: string) => data(`/cve-monitor/alerts/${id}/read`, unreadCveSchema, 'POST', {}),
};

export const securityApi = {
  policies: (projectId: string, offset = 0) => data(`/security-policies/${projectId}?offset=${offset}`, policyHistorySchema),
  savePolicy: (projectId: string, input: SecurityPolicyInput) => data(`/security-policies/${projectId}`, securityPolicySchema, 'POST', input),
  gate: (scanId: string) => data(`/security-gates/scans/${scanId}`, scanGateSchema),
  evaluate: (scanId: string, policyId: string) => data(`/security-gates/scans/${scanId}/evaluate`, gateEvaluationSchema, 'POST', { policyId }),
  overview: () => data('/security-gates/overview',gateOverviewSchema),
  preview: (projectId:string,config:SecurityPolicyConfig) =>
    data('/security-policies/'+projectId+'/preview',policyPreviewSchema,'POST',{config}),
  history: (offset = 0, filter:GateHistoryFilter = {}) => {
    const params = new URLSearchParams({offset:String(offset)});
    if (filter.projectId) params.set('projectId',filter.projectId);
    if (filter.outcome) params.set('outcome',filter.outcome);
    if (filter.origin) params.set('origin',filter.origin);
    return data('/security-gates?'+params, gateHistorySchema);
  },
};

export const githubActionsApi = {
  checkAttempt:(projectId:string,recordId:string) =>
    data('/github-actions/'+projectId+'/check-attempt',ciAttemptCheckSchema,'POST',{recordId,consent:true}),
  inspect:(projectId:string,input:CiInspectionInput) =>
    data('/github-actions/'+projectId+'/inspect',ciInspectionSchema,'POST',input),
  workflow: (projectId: string, input: CiWorkflowInput) => data(`/github-actions/${projectId}/workflow`, workflowExportSchema, 'POST', input),
  history: (projectId: string, offset = 0) => data(`/github-actions/${projectId}/history?offset=${offset}`, ciHistorySchema),
  importResult: (projectId: string, result: CiResult) => data(`/github-actions/${projectId}/history`, ciRecordSchema, 'POST', result),
};
