import { and, eq, sql } from 'drizzle-orm';
import type { AppDatabase } from '../../db/client.js';
import { findings, scans, scannerRuns } from '../../db/schema/index.js';
import { InputError } from '../projects/source.js';
import type { AiAssessment, AiTool } from '@appsec/shared';
import { findingZapDetails } from '../lab/zap-details.js';

export function redactText(text: string, credentials: (string | undefined)[] = []) {
  let result = text;
  for (const secret of credentials.filter((value): value is string => !!value)) result = result.split(secret).join('[REDACTED]');
  return result
    .replace(/-----BEGIN [^-]+PRIVATE KEY-----[\s\S]*?-----END [^-]+PRIVATE KEY-----/gi, '[REDACTED]')
    .replace(/\b(?:sk-[A-Za-z0-9_-]{8,}|gh[pousr]_[A-Za-z0-9_]{8,}|github_pat_[A-Za-z0-9_]{8,}|AKIA[A-Z0-9]{16}|eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b/g, '[REDACTED]')
    .replace(/\b(?:api[_ -]?key|password|secret|token|authorization)\s*[:=]\s*["']?[^\s"',;]{6,}/gi, '[REDACTED]');
}

export function safeAssessment(result: AiAssessment, credentials: (string | undefined)[]): AiAssessment {
  return {
    explanation: redactText(result.explanation, credentials),
    priority: result.priority,
    remediation: redactText(result.remediation, credentials),
    limitations: redactText(result.limitations, credentials),
    requestedTool: result.requestedTool,
  };
}

function safeIdentifier(value: string | null, pattern: RegExp, credentials: (string | undefined)[]) {
  if (!value || value.length > 200 || !pattern.test(value)) return null;
  const redacted = redactText(value, credentials);
  return redacted === value ? value : null;
}

export function findingContext(database: AppDatabase, scanId: string, findingId: string, credentials: (string | undefined)[] = []) {
  const row = database.db.select({ finding: findings, run: scannerRuns, scan: scans })
    .from(findings).innerJoin(scannerRuns, eq(findings.scannerRunId, scannerRuns.id))
    .innerJoin(scans, eq(scannerRuns.scanId, scans.id))
    .where(and(eq(scans.id, scanId), eq(findings.id, findingId))).get();
  if (!row) throw new InputError('NOT_FOUND', 'Finding is not part of this scan', 404);
  if (row.run.status !== 'completed' || ['running', 'queued'].includes(row.scan.status)) throw new InputError('AI_SCAN_STATE', 'Select a saved finding from a finished scan', 409);
  const f = row.finding;
  const zap = findingZapDetails(f, row.run.scannerId, row.scan.labTargetUrl);
  return {
    scanner: safeIdentifier(row.run.scannerId, /^(npm-audit|semgrep|gitleaks|osv-scanner|trivy-config|zap-passive|zap-crawl|zap-active)$/, credentials),
    category: safeIdentifier(f.category, /^(sca|sast|secret|iac|dast)$/, credentials),
    severity: f.severity,
    ruleId: safeIdentifier(f.ruleId, /^[A-Za-z0-9._:@/-]+$/, credentials),
    packageName: f.category === 'sca' ? safeIdentifier(f.packageName, /^(?:@[a-z0-9._-]+\/)?[a-z0-9][a-z0-9._-]*$/, credentials) : null,
    packageVersion: f.category === 'sca' ? safeIdentifier(f.packageVersion, /^\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.+-]+)?$/, credentials) : null,
    identifiers: f.identifiers.filter(value => safeIdentifier(value, /^(?:CVE-\d{4}-\d{4,}|CWE-\d{1,8}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4})$/, credentials) !== null).slice(0, 20),
    scanStatus: row.scan.status,
    ...(zap ? { zap: { title: zap.title, description: zap.description, impact: zap.impact, remediation: zap.remediation, alertRefs: zap.alertRefs, evidenceHeaders: zap.evidenceHeaders, evidencePresent: zap.evidencePresent, documentationUrl: zap.documentationUrl, targetKind: row.scan.labTargetUrl ? 'deployed HTTPS website' : 'isolated web test' } } : {}),
    evidence: 'Scanner-reported metadata only; no source or secret values are included.',
  };
}

export function executeApprovedTool(database: AppDatabase, scanId: string, findingId: string, tool: AiTool) {
  // Lookup the original finding through its scan, never accept model-supplied paths or IDs.
  const target = database.db.select({ category: findings.category, rule: findings.ruleId })
    .from(findings).innerJoin(scannerRuns, eq(findings.scannerRunId, scannerRuns.id))
    .where(and(eq(scannerRuns.scanId, scanId), eq(findings.id, findingId))).get();
  if (!target) throw new InputError('NOT_FOUND', 'Finding is not part of this scan', 404);
  const scope = tool === 'related_findings'
    ? and(eq(scannerRuns.scanId, scanId), eq(findings.category, target.category), eq(findings.ruleId, target.rule))
    : eq(scannerRuns.scanId, scanId);
  const counts = database.db.select({ severity: findings.severity, count: sql<number>`count(*)` })
    .from(findings).innerJoin(scannerRuns, eq(findings.scannerRunId, scannerRuns.id))
    .where(scope).groupBy(findings.severity).all();
  return { tool, severityCounts: counts, total: counts.reduce((total, item) => total + item.count, 0) };
}
