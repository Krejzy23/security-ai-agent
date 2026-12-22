import { and, desc, eq, inArray, sql } from 'drizzle-orm';
import type { AppDatabase } from '../../db/client.js';
import type { Config } from '../../config/index.js';
import { aiActions, findings, projects, scans, scannerRuns } from '../../db/schema/index.js';
import { InputError, packageName, packageVersion } from '../projects/source.js';
import { comparableRuns, earlierThan, hasCompleteChecks, previousTerminalScan } from '../scans/comparison.js';
import { SecurityPolicyService } from '../security-policies/service.js';
import { redactText } from '../ai/context.js';
import { findingZapDetails } from '../lab/zap-details.js';

type ReportFinding = ReturnType<ReportService['findingRows']>[number];

// npm audit fingerprints include the installed version. A version upgrade can retain the same advisory at the same dependency location.
export function npmDependencyKey(finding: Pick<ReportFinding, 'scannerId' | 'packageName' | 'packageVersion' | 'relativePath' | 'ruleId'>) {
  if (finding.scannerId !== 'npm-audit' || !packageName.safeParse(finding.packageName).success || !packageVersion.safeParse(finding.packageVersion).success ||
    !finding.relativePath?.startsWith('node_modules/') || finding.relativePath.includes('[REDACTED]')) return null;
  if (!/^npm:[1-9]\d*$/.test(finding.ruleId) && !(finding.ruleId.startsWith('transitive:') && packageName.safeParse(finding.ruleId.slice(11)).success)) return null;
  return JSON.stringify([finding.packageName, finding.ruleId, finding.relativePath]);
}
function npmDependencyGroups(rows: Iterable<[string, ReportFinding]>) {
  const groups = new Map<string, [string, ReportFinding][]>();
  for (const entry of rows) {
    const key = npmDependencyKey(entry[1]);
    if (key === null) continue;
    const group = groups.get(key) ?? [];
    group.push(entry);
    groups.set(key, group);
  }
  return groups;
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
    const rows = this.database.db.select({ finding: findings, scannerId: scannerRuns.scannerId, scannerVersion: scannerRuns.version, labTargetUrl: scans.labTargetUrl })
      .from(findings).innerJoin(scannerRuns, eq(findings.scannerRunId, scannerRuns.id)).innerJoin(scans, eq(scannerRuns.scanId, scans.id))
      .where(and(eq(scannerRuns.scanId, scanId), eq(scannerRuns.status, 'completed'))).orderBy(scannerRuns.scannerId, findings.fingerprint, findings.id).all();
    return rows.map(({ finding: f, scannerId, scannerVersion, labTargetUrl }) => {
      const zap = findingZapDetails(f, scannerId, labTargetUrl);
      return {
      id: f.id, scannerRunId: f.scannerRunId, scannerId: this.text(scannerId), scannerVersion: this.nullable(scannerVersion),
      ruleId: this.text(f.ruleId), fingerprint: this.text(f.fingerprint), category: f.category, severity: f.severity, originalSeverity: this.nullable(f.originalSeverity),
      title: this.text(zap?.title ?? f.title), description: this.text(zap?.description ?? f.description), relativePath: this.relativePath(f.relativePath),
      line: f.line, packageName: this.nullable(f.packageName), packageVersion: this.nullable(f.packageVersion),
      identifiers: f.identifiers.map(value => this.text(value)), confidence: this.nullable(f.confidence),
      reviewStatus: f.reviewStatus,
      evidence: f.redactedEvidence === null ? null : '[REDACTED]',
      ...(zap ? { zap: { ...zap, targetUrl: this.nullable(zap.targetUrl) } } : {}),
      };
    });
  }
  comparisonScanOptions(scanId: string) {
    const { scan } = this.getScan(scanId);
    return this.database.db.select({ id: scans.id, createdAt: scans.createdAt, status: scans.status, branch: scans.sourceBranch, revision: scans.sourceRevision })
      .from(scans).where(and(eq(scans.projectId, scan.projectId), eq(scans.mode, 'static'), inArray(scans.status, ['completed', 'failed', 'cancelled'])))
      .orderBy(desc(scans.createdAt), sql`scans.rowid desc`).all().map(row => ({ ...row, branch: this.nullable(row.branch), revision: this.nullable(row.revision) }));
  }
  private compare(scan: typeof scans.$inferSelect, current: ReportFinding[], runs: ReturnType<ReportService['runRows']>, baselineScanId?: string) {
    const previous = baselineScanId ? this.database.db.select().from(scans).where(and(eq(scans.id, baselineScanId), eq(scans.projectId, scan.projectId),
      eq(scans.mode, 'static'), inArray(scans.status, ['completed', 'failed', 'cancelled']), earlierThan(scan))).get() : previousTerminalScan(this.database, scan);
    if (baselineScanId && (!previous || scan.mode !== 'static')) throw new InputError('COMPARISON_SCOPE', 'Choose an earlier finished static scan from the same project. Refresh and retry.', 409);
    if (!previous || scan.mode !== 'static') return null;
    const oldRuns = this.runRows(previous.id);
    const scannerIds = [...new Set([...runs, ...oldRuns].map(run => run.scannerId))].sort();
    const comparableScanners = scannerIds.filter(id => {
      const before = oldRuns.filter(run => run.scannerId === id);
      const after = runs.filter(run => run.scannerId === id);
      return before.length === 1 && after.length === 1 && comparableRuns(before[0]!, after[0]!);
    });
    const excludedScanners = scannerIds.filter(id => !comparableScanners.includes(id));
    const key = (finding: ReportFinding) => JSON.stringify([finding.scannerId, finding.fingerprint]);
    const pick = (finding: ReportFinding) => ({ findingId: finding.id, scannerId: finding.scannerId, fingerprint: finding.fingerprint, title: finding.title,
      severity: finding.severity, ruleId: finding.ruleId, packageName: finding.packageName, packageVersion: finding.packageVersion,
      relativePath: finding.relativePath, line: finding.line, identifiers: finding.identifiers });
    const old = new Map(this.findingRows(previous.id).filter(row => comparableScanners.includes(row.scannerId)).map(row => [key(row), row]));
    const next = new Map(current.filter(row => comparableScanners.includes(row.scannerId)).map(row => [key(row), row]));
    const unchanged = (before: ReportFinding, after: ReportFinding, matchType: 'fingerprint' | 'dependency') => ({
      ...pick(after), previousFindingId: before.id, previousPackageVersion: before.packageVersion, matchType,
    });
    const unchangedFindings = [];
    for (const [id, row] of next) {
      const previousFinding = old.get(id);
      if (!previousFinding) continue;
      unchangedFindings.push(unchanged(previousFinding, row, 'fingerprint'));
      old.delete(id);
      next.delete(id);
    }
    const previousDependencies = npmDependencyGroups(old);
    for (const [identity, currentMatches] of npmDependencyGroups(next)) {
      const previousMatches = previousDependencies.get(identity);
      // Pair only unambiguous remaining occurrences. Do not conflate multiple installations or unrelated dependencies.
      if (previousMatches?.length !== 1 || currentMatches.length !== 1) continue;
      const [oldKey, previousFinding] = previousMatches[0]!;
      const [newKey, currentFinding] = currentMatches[0]!;
      if (previousFinding.packageVersion === currentFinding.packageVersion) continue;
      unchangedFindings.push(unchanged(previousFinding, currentFinding, 'dependency'));
      old.delete(oldKey);
      next.delete(newKey);
    }
    const newFindings = [...next.values()].map(pick);
    const notObservedFindings = [...old.values()].map(pick);
    return {
      previousScanId: previous.id, previousCreatedAt: previous.createdAt, previousBranch: this.nullable(previous.sourceBranch), currentBranch: this.nullable(scan.sourceBranch), sameBranch: previous.sourceBranch === scan.sourceBranch, comparableScanners, excludedScanners,
      newCount: newFindings.length, unchangedCount: unchangedFindings.length, notObservedCount: notObservedFindings.length,
      newFindings, unchangedFindings, notObservedFindings,
    };
  }
  build(scanId: string, baselineScanId?: string) {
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
      createdAt: scan.createdAt, startedAt: scan.startedAt, finishedAt: scan.finishedAt, sourceError: this.nullable(scan.sourceError), labTargetUrl: this.nullable(scan.labTargetUrl), labTargetUrls: scan.labTargetUrls?.map(url => this.text(url)) ?? null,
      counts, scannerRuns: runs.map(run => ({ id: run.id, scannerId: this.text(run.scannerId), version: this.nullable(run.version),
        status: run.status, findingCount: run.status === 'completed' ? findingCounts.get(run.id) ?? 0 : null, startedAt: run.startedAt, finishedAt: run.finishedAt, safeError: this.nullable(run.safeError), summary: run.summary })),
      findings: rows, comparison: this.compare(scan, rows, runs, baselineScanId), aiAssessments: assessments,
      securityGate: new SecurityPolicyService(this.database).gate(scan.id),
      limitations: ['Scanner-reported findings require review. Missing results from failed or skipped scanners are not evidence of security.',
        'Finding counts retain scanner provenance; different scanners may report the same underlying issue.',
        'Comparison uses matching completed scanner versions and adapter revisions. It matches fingerprints and uniquely retained npm audit rules at the same package and dependency location across version changes. Runs with check exceptions are excluded. Findings not observed again are not verified fixes. Cross-branch comparisons are read-only and cannot resolve findings.',
        'AI assessment metadata is advisory and separate from deterministic findings and human verdicts.',
        ...(scan.mode === 'zap-passive' ? [scan.labTargetUrl ? 'Remote passive test captures one HTTPS response without following redirects, then imports it into isolated ZAP. It does not crawl or actively test the site.' : 'ZAP analyzed a single approved HTTP response using passive rules.'] : []),
        ...(scan.mode === 'zap-crawl' ? [scan.labTargetUrl ? 'Remote controlled crawl captures only explicitly approved HTTPS pages reached by literal links, then imports each response into isolated ZAP without replay. It does not follow redirects, execute scripts, submit forms or actively attack the site.' : 'Crawling followed literal links only to approved GET URLs, within the configured page and depth limits.'] : []),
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
    ...(report.labTargetUrl ? [`Authorized URL: ${m(report.labTargetUrl)}`] : []),
    ...(report.labTargetUrls ? ['Approved crawl scope:', ...report.labTargetUrls.map(url => `- ${m(url)}`)] : []),
    `Created: ${m(report.createdAt)} · Started: ${m(report.startedAt)} · Finished: ${m(report.finishedAt)}`, '',
    report.complete ? 'All selected scanner runs completed.' : '**Incomplete coverage:** one or more selected runs or checks did not complete.',
    ...(report.sourceError ? ['', `Source error: ${m(report.sourceError)}`] : []), '',
    '## Summary', '', `Total reported findings: ${report.counts.total}`, '',
    '| Severity | Count |', '| --- | ---: |', ...Object.entries(report.counts.severity).map(([key, count]) => `| ${m(key)} | ${count} |`), '',
    '| Human verdict | Count |', '| --- | ---: |', ...Object.entries(report.counts.review).map(([key, count]) => `| ${m(key)} | ${count} |`), '',
    '## Security Gate', '', `Status: ${m(report.securityGate.state)}`,
    ...report.securityGate.evaluations.flatMap(evaluation => [
      `- Policy v${evaluation.policy.version} (${m(evaluation.origin)}): ${m(evaluation.result.outcome)} · ${m(evaluation.evaluatedAt)}`,
      ...(evaluation.result.baselineScanId ? [`  - Baseline: ${m(evaluation.result.baselineScanId)}`] : []),
      ...evaluation.result.checks.map(item => `  - ${m(item.label)}: ${m(item.outcome)} — ${m(item.detail)}`),
    ]), '',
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
    const describeChange = (label: string, row: typeof comparison.newFindings[number]) => {
      const location = row.packageName ? `${row.packageName}${row.packageVersion ? `@${row.packageVersion}` : ''}` : row.relativePath;
      return `- ${label}: ${m(row.scannerId)} · ${m(row.severity)} · ${m(row.title)} · Rule ${m(row.ruleId)} · ${m(location)} · ${m(row.fingerprint)}`;
    };
    lines.push(`Previous scan: ${m(comparison.previousScanId)}`, `Previous branch: ${m(comparison.previousBranch)} · Current branch: ${m(comparison.currentBranch)}`, ...(comparison.sameBranch ? [] : ['Cross-branch comparison: observations cannot be used to resolve findings.']), `Comparable scanners: ${m(comparison.comparableScanners.join(', ') || 'None')}`,
      `Excluded scanners: ${m(comparison.excludedScanners.join(', ') || 'None')}`, '',
      `New: ${comparison.newCount} · Unchanged: ${comparison.unchangedCount} · Not observed again: ${comparison.notObservedCount}`, '',
      ...comparison.newFindings.map(row => describeChange('New', row)),
      ...comparison.unchangedFindings.map(row => `${describeChange('Still present', row)}${row.matchType === 'dependency' ? ` · Version changed from ${m(row.previousPackageVersion)} to ${m(row.packageVersion)}` : ''}`),
      ...comparison.notObservedFindings.map(row => describeChange('Not observed again', row)));
  } else lines.push('No previous terminal scan on the same project and branch.');
  lines.push('', '## Findings', '');
  if (!report.findings.length) lines.push('No saved findings from completed scanner runs.');
  for (const f of report.findings) lines.push(`### ${m(f.title)}`, '', `- Scanner: ${m(f.scannerId)} ${m(f.scannerVersion)} · Rule: ${m(f.ruleId)}`,
    `- Severity: ${m(f.severity)} · Original: ${m(f.originalSeverity)} · Human review: ${m(f.reviewStatus)}`,
    `- Location: ${m(f.relativePath)}${f.line ? `:${f.line}` : ''} · Package: ${m(f.packageName)}@${m(f.packageVersion)}`,
    `- Identifiers: ${m(f.identifiers.join(', ') || 'None')}`, `- Fingerprint: ${m(f.fingerprint)}`,
    `- Evidence: ${m(f.evidence)}`, '', m(f.description),
    ...(f.zap ? ['', `- Affected URL: ${m(f.zap.targetUrl)}`, `- Alert references: ${m(f.zap.alertRefs.join(', ') || 'Not recorded')}`,
      `- Impact: ${m(f.zap.impact)}`, `- Suggested remediation: ${m(f.zap.remediation)}`,
      `- Observed header names: ${m(f.zap.evidenceHeaders.join(', ') || 'Not recorded')}`,
      `- Raw evidence: ${m(f.zap.evidencePresent === null ? 'Historical evidence not retained' : f.zap.evidencePresent ? 'Scanner supplied evidence; values redacted' : 'No evidence value reported')}`,
      `- ZAP documentation: ${m(f.zap.documentationUrl)}`] : []), '');
  lines.push('## AI assessment metadata', '', '| Finding | Provider | Model | Status | Suggested priority |', '| --- | --- | --- | --- | --- |',
    ...report.aiAssessments.map(row => `| ${m(row.findingId)} | ${m(row.provider)} | ${m(row.model)} | ${m(row.status)} | ${m(row.suggestedPriority)} |`), '', '## Limitations', '', ...report.limitations.map(value => `- ${m(value)}`), '');
  return lines.join('\n');
}
