import { zapEvidenceHeaders, zapObservationSchema, zapRuleDetails, type ZapDetails, type ZapObservation } from '@appsec/shared';
import type { findings } from '../../db/schema/index.js';

const zapScannerIds = new Set(['zap-passive', 'zap-crawl', 'zap-active']);

export function zapObservation(target: string, pluginId: string, reference: unknown, param: unknown, evidence: unknown): ZapObservation {
  const url = new URL(target);
  // Only the independently authorized target is retained. Query values, fragments,
  // raw response evidence, cookies and scanner-supplied payloads are never stored.
  const targetUrl = url.origin + url.pathname;
  const ref = typeof reference === 'string' && (reference === pluginId || (reference.startsWith(pluginId + '-') && /^\d{1,6}$/.test(reference.slice(pluginId.length + 1)))) ? reference : pluginId;
  const header = typeof param === 'string' ? zapEvidenceHeaders.find(name => name === param.toLowerCase()) : undefined;
  return zapObservationSchema.parse({ targetUrl, alertRefs: [ref], evidenceHeaders: header ? [header] : [], evidencePresent: typeof evidence === 'string' && evidence.length > 0 });
}

export function mergeZapObservations(before: ZapObservation, after: ZapObservation): ZapObservation {
  return {
    targetUrl: before.targetUrl,
    alertRefs: [...new Set([...before.alertRefs, ...after.alertRefs])].slice(0, 20),
    evidenceHeaders: [...new Set([...before.evidenceHeaders, ...after.evidenceHeaders])],
    evidencePresent: before.evidencePresent || after.evidencePresent,
  };
}

export function findingZapDetails(finding: Pick<typeof findings.$inferSelect, 'ruleId' | 'zapObservation'>, scannerId: string, historicalTargetUrl: string | null = null): ZapDetails | null {
  if (!zapScannerIds.has(scannerId)) return null;
  const rule = zapRuleDetails(finding.ruleId);
  if (!rule) return null;
  const observation = zapObservationSchema.safeParse(finding.zapObservation);
  let targetUrl = observation.success ? observation.data.targetUrl : null;
  if (!targetUrl && historicalTargetUrl) {
    // Older remote scans recorded the exact HTTPS URL on the scan itself.
    const historical = zapObservationSchema.safeParse({ targetUrl: historicalTargetUrl, alertRefs: [], evidenceHeaders: [], evidencePresent: false });
    if (historical.success) targetUrl = historical.data.targetUrl;
  }
  return {
    ...rule, targetUrl,
    alertRefs: observation.success ? observation.data.alertRefs : [],
    evidenceHeaders: observation.success ? observation.data.evidenceHeaders : [],
    evidencePresent: observation.success ? observation.data.evidencePresent : null,
  };
}
