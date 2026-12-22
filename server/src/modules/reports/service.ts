import { and, desc, eq, inArray, isNull, lt, or, sql } from 'drizzle-orm';
import type { AppDatabase } from '../../db/client.js';
import type { Config } from '../../config/index.js';
import { aiActions, findings, projects, scans, scannerRuns } from '../../db/schema/index.js';
import { InputError } from '../projects/source.js';
import { redactText } from '../ai/context.js';

type ReportFinding = ReturnType<ReportService['findingRows']>[number];

function hasCompleteChecks(run: typeof scannerRuns.$inferSelect) {
  return run.status === 'completed' && (run.summary?.exceptions ?? 0) === 0;
}

export class ReportService {
  constructor(private database: AppDatabase, private config: Config) {}
  private text(value: string) {
    return redactText(value, [this.config.ai.openaiKey, this.config.githubToken]).replace(/\p{Cc}/gu, char => /[\r\n\t]/.test(char) ? char : '').slice(0, 4000);
  }
  private nullable(value: string | null) { return value === null ? null : this.text(value); }
  private relativePath(value: string | null) {
    if (value === null || /^(?:[A-Za-z]:|[/\\])/.test(value) || value.split(/[/\\]/).includes('..')) return null;
    return this.text(value);
  }
  private getScan(id: string) {
    const row = this.database.db.select({ scan: scans, project: projects }).from(scans).innerJoin(projects, eq(scans.projectId, projects.id)).where(eq(scans.id, id)).get();
    if (!row) throw new InputError('NOT_FOUND', 'Scan not found', 404);
    if (['queued', 'running'].includes(row.scan.status)) throw new InputError('REPORT_PENDING', 'Report is available after the scan finishes', 409);
    return row;
  }
  private runRows(scanId: string) {
    return this.database.db.select().from(scannerRuns).where(eq(scannerRuns.scanId, scanId)).orderBy(scannerRuns.scannerId, scannerRuns.id).all();
  }
  findingRows(scanId: string) {
    const rows = this.database.db.select({ finding: findings, scannerId: scannerRuns.scannerId, scannerVersion: scannerRuns.version })
      .from(findings).innerJoin(scannerRuns, eq(findings.scannerRunId, scannerRuns.id))
      .where(and(eq(scannerRuns.scanId, scanId), eq(scannerRuns.status, 'completed'))).orderBy(scannerRuns.scannerId, findings.fingerprint, findings.id).all();
    return rows.map(({ finding: f, scannerId, scannerVersion }) => ({
      id: f.id, scannerRunId: f.scannerRunId, scannerId: this.text(scannerId), scannerVersion: this.nullable(scannerVersion),
      ruleId: this.text(f.ruleId), fingerprint: this.text(f.fingerprint), category: f.category, severity: f.severity, originalSeverity: this.nullable(f.originalSeverity),
      title: this.text(f.title), description: this.text(f.description), relativePath: this.relativePath(f.relativePath),
      line: f.line, packageName: this.nullable(f.packageName), packageVersion: this.nullable(f.packageVersion),
      identifiers: f.identifiers.map(value => this.text(value)), confidence: this.nullable(f.confidence),
      reviewStatus: f.reviewStatus,
      evidence: f.redactedEvidence === null ? null : '[REDACTED]',
    }));
  }
  private compare(scan: typeof scans.$inferSelect, current: ReportFinding[], runs: ReturnType<ReportService['runRows']>) {
    const previous = this.database.db.select().from(scans).where(and(eq(scans.projectId, scan.projectId),
      eq(scans.mode, scan.mode),
      scan.sourceBranch === null ? isNull(scans.sourceBranch) : eq(scans.sourceBranch, scan.sourceBranch),
      or(lt(scans.createdAt, scan.createdAt), and(eq(scans.createdAt, scan.createdAt), sql`scans.rowid < (select rowid from scans where id = ${scan.id})`)),
      inArray(scans.status, ['completed', 'failed', 'cancelled'])))
      .orderBy(desc(scans.createdAt), sql`scans.rowid desc`).limit(1).get();
    if (!previous || scan.mode !== 'static') return null;
    const oldRuns = this.runRows(previous.id);
    const scannerIds = [...new Set([...runs, ...oldRuns].map(run => run.scannerId))].sort();
    const comparableScanners = scannerIds.filter(id => {
      const before = oldRuns.filter(run => run.scannerId === id);
      const after = runs.filter(run => run.scannerId === id);
      return before.length === 1 && after.length === 1 && hasCompleteChecks(before[0]!) && hasCompleteChecks(after[0]!) &&
        before[0]!.version !== null && before[0]!.version === after[0]!.version &&
        (before[0]!.summary?.adapterRevision ?? 1) === (after[0]!.summary?.adapterRevision ?? 1);
    });
    const excludedScanners = scannerIds.filter(id => !comparableScanners.includes(id));
    const key = (finding: ReportFinding) => JSON.stringify([finding.scannerId, finding.fingerprint]);
    const pick = (finding: ReportFinding) => ({ findingId: finding.id, scannerId: finding.scannerId, fingerprint: finding.fingerprint, title: finding.title });
    const old = new Map(this.findingRows(previous.id).filter(row => comparableScanners.includes(row.scannerId)).map(row => [key(row), row]));
    const next = new Map(current.filter(row => comparableScanners.includes(row.scannerId)).map(row => [key(row), row]));
    const newFindings = [...next].filter(([id]) => !old.has(id)).map(([, row]) => pick(row));
    const notObservedFindings = [...old].filter(([id]) => !next.has(id)).map(([, row]) => pick(row));
    return {
      previousScanId: previous.id, previousCreatedAt: previous.createdAt, comparableScanners, excludedScanners,
      newCount: newFindings.length, unchangedCount: [...next.keys()].filter(id => old.has(id)).length, notObservedCount: notObservedFindings.length,
      newFindings, notObservedFindings,
    };
  }
  build(scanId: string) {
    const { scan, project } = this.getScan(scanId);
    const runs = this.runRows(scanId);
    const rows = this.findingRows(scanId);
    const counts = {
      total: rows.length, severity: { critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 },
      review: { unreviewed: 0, confirmed: 0, false_positive: 0 }, category: Object.create(null) as Record<string, number>,
    };
    for (const row of rows) {
      counts.severity[row.severity]++;
      counts.review[row.reviewStatus]++;
      counts.category[row.category] = (counts.category[row.category] ?? 0) + 1;
    }
    const findingCounts = new Map<string, number>();
    for (const row of rows) findingCounts.set(row.scannerRunId, (findingCounts.get(row.scannerRunId) ?? 0) + 1);
    const complete = scan.status === 'completed' && runs.length > 0 && runs.length === scan.selectedScanners.length &&
      runs.every(run => hasCompleteChecks(run) && scan.selectedScanners.includes(run.scannerId));
    const assessments = this.database.db.select({ id: aiActions.id, findingId: aiActions.findingId, provider: aiActions.provider,
      model: aiActions.model, status: aiActions.status, inputTokens: aiActions.inputTokens, outputTokens: aiActions.outputTokens,
      estimatedCostMicros: aiActions.estimatedCostMicros, result: aiActions.result }).from(aiActions).where(eq(aiActions.scanId, scanId)).orderBy(aiActions.createdAt, aiActions.id).all()
      .map(row => ({ id: row.id, findingId: row.findingId, provider: row.provider, model: this.text(row.model), status: row.status,
        inputTokens: row.inputTokens, outputTokens: row.outputTokens, estimatedCostMicros: row.estimatedCostMicros,
        suggestedPriority: row.result?.priority ?? null }));
    return {
      schemaVersion: 1, scanId: scan.id, projectName: this.text(project.name), sourceType: project.sourceType, mode: scan.mode,
      branch: this.nullable(scan.sourceBranch), revision: this.nullable(scan.sourceRevision), status: scan.status, complete,
      createdAt: scan.createdAt, startedAt: scan.startedAt, finishedAt: scan.finishedAt, sourceError: this.nullable(scan.sourceError),
      counts, scannerRuns: runs.map(run => ({ id: run.id, scannerId: this.text(run.scannerId), version: this.nullable(run.version),
        status: run.status, findingCount: run.status === 'completed' ? findingCounts.get(run.id) ?? 0 : null, startedAt: run.startedAt, finishedAt: run.finishedAt, safeError: this.nullable(run.safeError), summary: run.summary })),
      findings: rows, comparison: this.compare(scan, rows, runs), aiAssessments: assessments,
      limitations: ['Scanner-reported findings require review. Missing results from failed or skipped scanners are not evidence of security.',
        'Finding counts retain scanner provenance; different scanners may report the same underlying issue.',
        'Comparison tracks scanner fingerprints with matching completed scanner versions and adapter revisions; runs with check exceptions are excluded. Findings not observed again are not verified fixes.',
        'AI assessment metadata is advisory and separate from deterministic findings and human verdicts.',
        ...(scan.mode === 'zap-passive' ? ['ZAP analyzed a single approved HTTP response using passive rules.'] : []),
        ...(scan.mode === 'zap-crawl' ? ['Crawling followed literal links only to approved GET URLs, within the configured page and depth limits.'] : []),
        ...(scan.mode === 'zap-active' ? ['Active testing was restricted to the approved GET query parameter with one low-strength reflected XSS rule. Active and passive findings are scanner-reported.'] : []),
        ...(scan.mode === 'mobsf-dynamic' ? ['MobSF dynamic coverage records execution of an approved Android activity in a dedicated emulator. Runtime counts describe observed execution and data collection. Reset and dispose of the emulator after each test.'] : []),
        ...(scan.mode === 'mobsf-static' ? ['MobSF analyzed an approved APK or IPA using its static scorecard. No mobile app was executed.'] : []),
        ...(scan.mode === 'expo-doctor' ? ['Expo Doctor diagnostics cover a sanitized offline npm manifest snapshot. Diagnostic failures are not vulnerability findings.'] : []),
        ...(scan.mode !== 'static' ? ['Lab scan comparisons are disabled because environment and artifact identities can change. Dispose of interrupted dedicated services before retrying.'] : [])],
    };
  }
}

export type ScanReport = ReturnType<ReportService['build']>;

// Treat all report fields as plain text in Markdown, including scanner-controlled strings.
export function markdownText(value: string | number | null) {
  if (value === null) return '—';
  return String(value).replace(/[\r\n\t]/g, ' ').replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/[\\`*_{}[\]()#+.!|:~-]/g, '\\$&');
}
export function renderMarkdown(report: ScanReport) {
  const m = markdownText;
  const lines = [
    '# AppSec scan report', '', `Project: ${m(report.projectName)}`, `Scan: ${m(report.scanId)}`, `Status: ${m(report.status)}`,
    `Mode: ${m(report.mode)} · Source: ${m(report.sourceType)} · Branch: ${m(report.branch)} · Commit: ${m(report.revision)}`,
    `Created: ${m(report.createdAt)} · Started: ${m(report.startedAt)} · Finished: ${m(report.finishedAt)}`, '',
    report.complete ? 'All selected scanner runs completed.' : '**Incomplete coverage:** one or more selected runs or checks did not complete.',
    ...(report.sourceError ? ['', `Source error: ${m(report.sourceError)}`] : []), '',
    '## Summary', '', `Total reported findings: ${report.counts.total}`, '',
    '| Severity | Count |', '| --- | ---: |', ...Object.entries(report.counts.severity).map(([key, count]) => `| ${m(key)} | ${count} |`), '',
    '| Human verdict | Count |', '| --- | ---: |', ...Object.entries(report.counts.review).map(([key, count]) => `| ${m(key)} | ${count} |`), '',
    '## Scanner runs', '', '| Scanner | Version | Status | Reported | Checks | Exceptions | Error |', '| --- | --- | --- | ---: | ---: | ---: | --- |',
    ...report.scannerRuns.map(run => `| ${m(run.scannerId)} | ${m(run.version)} | ${m(run.status)} | ${m(run.findingCount)} | ${m(run.summary?.checked ?? null)} | ${m(run.summary?.exceptions ?? null)} | ${m(run.safeError)} |`), '',
    ...report.scannerRuns.filter(run => run.scannerId === 'mobsf-dynamic' && run.summary).flatMap(run => [
      '### Android runtime coverage', '',
      `- Observed app processes: ${m(run.summary?.runtimeProcesses ?? null)}`,
      `- Approved activity launches: ${m(run.summary?.activityLaunches ?? null)}`,
      `- Report-indexed screenshots: ${m(run.summary?.runtimeScreenshots ?? null)}`,
      `- Observed URL references: ${m(run.summary?.observedUrls ?? null)}`,
      `- Runtime XML files: ${m(run.summary?.runtimeXmlFiles ?? null)}`,
      `- Runtime database files: ${m(run.summary?.runtimeDatabaseFiles ?? null)}`, '',
    ]),
    '## Category breakdown', '', '| Category | Count |', '| --- | ---: |', ...Object.entries(report.counts.category).map(([key, count]) => `| ${m(key)} | ${count} |`), '',
    '## Previous scan comparison', '',
  ];
  if (report.comparison) {
    const comparison = report.comparison;
    lines.push(`Previous scan: ${m(comparison.previousScanId)}`, `Comparable scanners: ${m(comparison.comparableScanners.join(', ') || 'None')}`,
      `Excluded scanners: ${m(comparison.excludedScanners.join(', ') || 'None')}`, '',
      `New: ${comparison.newCount} · Unchanged: ${comparison.unchangedCount} · Not observed again: ${comparison.notObservedCount}`, '',
      ...comparison.newFindings.map(row => `- New: ${m(row.scannerId)} · ${m(row.title)} · ${m(row.fingerprint)}`),
      ...comparison.notObservedFindings.map(row => `- Not observed again: ${m(row.scannerId)} · ${m(row.title)} · ${m(row.fingerprint)}`));
  } else lines.push('No previous terminal scan on the same project and branch.');
  lines.push('', '## Findings', '');
  if (!report.findings.length) lines.push('No saved findings from completed scanner runs.');
  for (const f of report.findings) lines.push(`### ${m(f.title)}`, '', `- Scanner: ${m(f.scannerId)} ${m(f.scannerVersion)} · Rule: ${m(f.ruleId)}`,
    `- Severity: ${m(f.severity)} · Original: ${m(f.originalSeverity)} · Human review: ${m(f.reviewStatus)}`,
    `- Location: ${m(f.relativePath)}${f.line ? `:${f.line}` : ''} · Package: ${m(f.packageName)}@${m(f.packageVersion)}`,
    `- Identifiers: ${m(f.identifiers.join(', ') || 'None')}`, `- Fingerprint: ${m(f.fingerprint)}`,
    `- Evidence: ${m(f.evidence)}`, '', m(f.description), '');
  lines.push('## AI assessment metadata', '', '| Finding | Provider | Model | Status | Suggested priority |', '| --- | --- | --- | --- | --- |',
    ...report.aiAssessments.map(row => `| ${m(row.findingId)} | ${m(row.provider)} | ${m(row.model)} | ${m(row.status)} | ${m(row.suggestedPriority)} |`), '', '## Limitations', '', ...report.limitations.map(value => `- ${m(value)}`), '');
  return lines.join('\n');
}
