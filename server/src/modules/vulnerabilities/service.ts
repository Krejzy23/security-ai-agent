import { comparableRuns, hasCompleteChecks } from '../scans/comparison.js';
import { createHash } from 'node:crypto';
import { count, desc, eq, sql } from 'drizzle-orm';
import type { AssetCriticality, BulkWorkflowInput, ComparisonResolution, ComparisonResolveInput, RetestObservation, Vulnerability, VulnerabilityInventory, Workflow, WorkflowInput } from '@appsec/shared';
import type { AppDatabase } from '../../db/client.js';
import type { Config } from '../../config/index.js';
import { assetRisks, findings, projects, scans, scannerRuns, vulnerabilityWorkflowEvents, vulnerabilityWorkflows } from '../../db/schema/index.js';
import { redactText } from '../ai/context.js';
import { InputError } from '../projects/source.js';
import { ReportService, npmDependencyKey } from '../reports/service.js';
import { findingZapDetails } from '../lab/zap-details.js';

const dependencyScanners = new Set(['npm-audit', 'osv-scanner']);
type Run = typeof scannerRuns.$inferSelect;
type ScopeRun = { scan: typeof scans.$inferSelect; run: Run; matches: Map<string, typeof findings.$inferSelect> };
const scope = (scan: typeof scans.$inferSelect, scannerId: string) => JSON.stringify([
  scan.projectId, scan.sourceBranch, scan.mode, scannerId, scan.mode === 'static' ? null : scan.id,
]);
const identity = (key: string, fingerprint: string) => createHash('sha256').update(JSON.stringify([key, fingerprint])).digest('hex');
const defaultWorkflow: Workflow = { status: 'open', priority: 'unset', assignee: '', note: '', dueDate: null, updatedAt: null };
function workflowOf(saved: typeof vulnerabilityWorkflows.$inferSelect | undefined): Workflow {
  return saved ? { status: saved.status, priority: saved.priority, assignee: saved.assignee, note: saved.note, dueDate: saved.dueDate, updatedAt: saved.updatedAt } : { ...defaultWorkflow };
}
function recommendation(severity: string, score: number | null, criticality: AssetCriticality): Vulnerability['suggestedPriority'] {
  const rank = ['unknown', 'info', 'low', 'medium', 'high', 'critical'];
  const scoreRank = score === null ? 0 : score >= 9 ? 5 : score >= 7 ? 4 : score >= 4 ? 3 : score > 0 ? 2 : 1;
  const level = Math.max(rank.indexOf(severity), scoreRank);
  if (level <= 0) return 'unset';
  const adjusted = level + (criticality === 'critical' ? 1 : 0);
  if (adjusted >= 5) return 'urgent';
  if (adjusted >= 4 || (level >= 3 && criticality === 'high')) return 'high';
  return adjusted >= 3 ? 'normal' : 'low';
}

function retestHistory(runs: ScopeRun[], fingerprint: string) {
  const retests: RetestObservation[] = [];
  let basis: Run | undefined;
  let missing = false;
  let recurrenceCount = 0;
  for (const { scan, run, matches } of runs) {
    const finding = run.status === 'completed' ? matches.get(fingerprint) : undefined;
    if (!basis && !finding) continue;
    let observation: RetestObservation['observation'] = 'inconclusive';
    if (finding) {
      observation = 'observed';
      if (basis && missing && comparableRuns(basis, run)) recurrenceCount++;
      basis = run;
      missing = false;
    } else if (basis && comparableRuns(basis, run)) {
      observation = 'not_observed';
      missing = true;
    }
    retests.push({ scanId: scan.id, runId: run.id, createdAt: scan.createdAt, revision: scan.sourceRevision, version: run.version,
      scannerStatus: run.status === 'completed' && !hasCompleteChecks(run) ? 'partial' : run.status, observation, findingId: finding?.id ?? null });
  }
  return { retests, recurrenceCount };
}

export class VulnerabilityService {
  constructor(private database: AppDatabase, private config: Config) {}

  private safe(value: string) {
    return redactText(value, [this.config.ai.openaiKey, this.config.githubToken]);
  }

  private collect(detailId?: string) {
    const db = this.database.db;
    const runs = db.select({ scan: scans, run: scannerRuns }).from(scannerRuns)
      .innerJoin(scans, eq(scannerRuns.scanId, scans.id)).orderBy(scans.createdAt, sql`scans.rowid`, scannerRuns.id).all();
    const workflow = new Map(db.select().from(vulnerabilityWorkflows).all().map(row => [row.id, row]));
    const risks = db.select().from(assetRisks).all();
    const criticalities = new Map(risks.map(row => [row.projectId, row.criticality]));
    const byRun = new Map<string, Map<string, typeof findings.$inferSelect>>();
    for (const finding of db.select().from(findings).all()) {
      const rows = byRun.get(finding.scannerRunId) ?? new Map();
      if (!rows.has(finding.fingerprint)) rows.set(finding.fingerprint, finding);
      byRun.set(finding.scannerRunId, rows);
    }
    const scopes = new Map<string, ScopeRun[]>();
    const successful = new Map<string, ScopeRun>();
    const observed = new Map<string, { item: Vulnerability; key: string; fingerprint: string }>();
    for (const { scan, run } of runs) {
      const key = scope(scan, run.scannerId);
      const matches = byRun.get(run.id) ?? new Map<string, typeof findings.$inferSelect>();
      const scoped = { scan, run, matches };
      const attempts = scopes.get(key) ?? [];
      attempts.push(scoped);
      scopes.set(key, attempts);
      if (hasCompleteChecks(run)) successful.set(key, scoped);
      if (run.status !== 'completed') continue;
      for (const finding of matches.values()) {
        const id = identity(key, finding.fingerprint);
        const old = observed.get(id)?.item;
        const criticality = criticalities.get(scan.projectId) ?? 'normal';
        const score = finding.cvssScore;
        const vector = finding.cvssVector ?? (/^CVSS_V[234]:[A-Za-z0-9:/.+_()-]{1,200}$/.test(finding.originalSeverity ?? '') ? finding.originalSeverity : null);
        observed.set(id, { key, fingerprint: finding.fingerprint, item: {
          id, projectId: scan.projectId, branch: scan.sourceBranch, mode: scan.mode, scannerId: run.scannerId,
          findingId: finding.id, scanId: scan.id, title: this.safe(findingZapDetails(finding, run.scannerId, scan.labTargetUrl)?.title ?? finding.title), severity: finding.severity,
          packageName: finding.packageName === null ? null : this.safe(finding.packageName),
          packageVersion: finding.packageVersion === null ? null : this.safe(finding.packageVersion),
          relativePath: finding.relativePath === null || /^(?:[A-Za-z]:|[/\\])/.test(finding.relativePath) || finding.relativePath.split(/[/\\]/).includes('..') ? null : this.safe(finding.relativePath),
          identifiers: finding.identifiers.filter(value => /^(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|CWE-\d+)$/.test(value)),
          reviewStatus: finding.reviewStatus, firstSeen: old?.firstSeen ?? scan.createdAt,
          lastSeen: scan.createdAt, occurrences: (old?.occurrences ?? 0) + 1,
          observation: 'observed', latestScanId: scan.id, recurrenceCount: 0,
          assetCriticality: criticality, suggestedPriority: recommendation(finding.severity, score, criticality),
          cvss: score !== null || vector !== null ? { score, vector } : null,
          workflow: workflowOf(workflow.get(id)),
        } });
      }
    }
    let detailRetests: RetestObservation[] = [];
    for (const { item, key, fingerprint } of observed.values()) {
      const { retests, recurrenceCount } = retestHistory(scopes.get(key)!, fingerprint);
      const last = retests.at(-1)!;
      item.latestScanId = last.scanId;
      item.observation = last.observation;
      item.recurrenceCount = recurrenceCount;
      if (item.id === detailId) detailRetests = retests.reverse();
    }
    const coverage = [...scopes.entries()].flatMap(([key, attempts]) => {
      const { scan, run } = attempts.at(-1)!;
      if (scan.mode !== 'static' || !dependencyScanners.has(run.scannerId)) return [];
      return [{ projectId: scan.projectId, branch: scan.sourceBranch, scannerId: run.scannerId, scanId: scan.id,
        attemptedAt: scan.createdAt, status: run.status === 'completed' && !hasCompleteChecks(run) ? 'partial' : run.status,
        successfulScanId: successful.get(key)?.scan.id ?? null, successfulAt: successful.get(key)?.scan.createdAt ?? null }];
    });
    const inventory: VulnerabilityInventory = { findings: [...observed.values()].map(({ item }) => item).sort((a, b) => b.lastSeen.localeCompare(a.lastSeen)), coverage, assetRisks: risks };
    return { inventory, detailRetests };
  }

  inventory() { return this.collect().inventory; }

  detail(id: string, historyOffset = 0, retestOffset = 0) {
    const { inventory, detailRetests } = this.collect(id);
    if (!inventory.findings.some(row => row.id === id)) throw new InputError('NOT_FOUND', 'Vulnerability not found', 404);
    const db = this.database.db;
    const where = eq(vulnerabilityWorkflowEvents.vulnerabilityId, id);
    return {
      history: db.select().from(vulnerabilityWorkflowEvents).where(where).orderBy(desc(vulnerabilityWorkflowEvents.id)).limit(50).offset(historyOffset).all(),
      historyTotal: db.select({ total: count() }).from(vulnerabilityWorkflowEvents).where(where).get()!.total,
      retests: detailRetests.slice(retestOffset, retestOffset + 50), retestTotal: detailRetests.length,
    };
  }

  private save(item: Vulnerability, input: WorkflowInput, verification?: typeof vulnerabilityWorkflowEvents.$inferInsert['verification']) {
    const db = this.database.db;
    const previous = item.workflow;
    if (input.expectedUpdatedAt !== undefined && input.expectedUpdatedAt !== previous.updatedAt) throw new InputError('WORKFLOW_CONFLICT', 'Workflow changed. Refresh and retry.', 409);
    const reason = this.safe(input.reason ?? '');
    const note = this.safe(input.note);
    if (input.status === 'accepted_risk' && previous.status !== 'accepted_risk' && !reason.trim() && !note.trim()) {
      throw new InputError('RISK_REASON_REQUIRED', 'Record a reason for accepting risk', 400);
    }
    const fields = { status: input.status, priority: input.priority, assignee: this.safe(input.assignee), note, dueDate: input.dueDate === undefined ? previous.dueDate : input.dueDate };
    if (Object.entries(fields).every(([key, value]) => previous[key as keyof typeof fields] === value)) return previous;
    const updatedAt = new Date(Math.max(Date.now(), previous.updatedAt ? Date.parse(previous.updatedAt) + 1 : 0)).toISOString();
    const workflow = { ...fields, updatedAt };
    db.insert(vulnerabilityWorkflows).values({ id: item.id, projectId: item.projectId, ...workflow })
      .onConflictDoUpdate({ target: vulnerabilityWorkflows.id, set: workflow }).run();
    db.insert(vulnerabilityWorkflowEvents).values({ verification, vulnerabilityId: item.id, previous, current: workflow, reason, createdAt: updatedAt }).run();
    return workflow;
  }

  update(id: string, input: WorkflowInput) {
    return this.database.db.transaction(() => {
      const item = this.inventory().findings.find(row => row.id === id);
      if (!item) throw new InputError('NOT_FOUND', 'Vulnerability not found', 404);
      return this.save(item, input);
    });
  }

  bulkUpdate(input: BulkWorkflowInput) {
    return this.database.db.transaction(() => {
      const items = new Map(this.inventory().findings.map(row => [row.id, row]));
      return input.targets.map(target => {
        const item = items.get(target.id);
        if (!item) throw new InputError('NOT_FOUND', 'Vulnerability not found', 404);
        return { id: target.id, workflow: this.save(item, { ...item.workflow, ...input.patch, reason: input.reason, expectedUpdatedAt: target.expectedUpdatedAt }) };
      });
    });
  }

  private comparisonResolutionState(scanId: string, baselineScanId?: string) {
    const report = new ReportService(this.database, this.config).build(scanId, baselineScanId);
    const comparison = report.comparison;
    if (!comparison) throw new InputError('COMPARISON_UNAVAILABLE', 'A previous comparable static scan is required', 409);
    if (!comparison.sameBranch) throw new InputError('COMPARISON_SCOPE', 'Resolve findings only from a comparable retest on the same branch', 409);
    const db = this.database.db;
    const previous = db.select().from(scans).where(eq(scans.id, comparison.previousScanId)).get();
    if (!previous) throw new InputError('COMPARISON_CHANGED', 'Comparison changed. Refresh and retry.', 409);
    const previousFindings = db.select({ id: findings.id, fingerprint: findings.fingerprint, scannerId: scannerRuns.scannerId }).from(findings)
      .innerJoin(scannerRuns, eq(findings.scannerRunId, scannerRuns.id)).where(eq(scannerRuns.scanId, previous.id)).all();
    const previousIds = new Map(previousFindings.map(({ id, fingerprint, scannerId }) => [id, identity(scope(previous, scannerId), fingerprint)]));
    const items = new Map(this.inventory().findings.map(item => [item.id, item]));
    const currentDependencies = new Set(report.findings.map(npmDependencyKey).filter(key => key !== null));
    const entries: ComparisonResolution['entries'] = comparison.notObservedFindings.map(finding => {
      const vulnerabilityId = previousIds.get(finding.findingId) ?? null;
      const item = vulnerabilityId ? items.get(vulnerabilityId) : undefined;
      const dependencyKey = npmDependencyKey(finding);
      // An absent fingerprint is insufficient if the same npm rule remains at its dependency location (including ambiguous occurrences).
      const reason = !item ? 'unavailable' : item.latestScanId !== scanId || item.observation !== 'not_observed' ? 'newer_retest' :
        dependencyKey && currentDependencies.has(dependencyKey) ? 'still_reported' : item.workflow.status === 'resolved' ? 'already_resolved' : null;
      return { findingId: finding.findingId, vulnerabilityId, status: item?.workflow.status ?? null,
        updatedAt: item?.workflow.updatedAt ?? null, eligible: reason === null, reason };
    });
    return { previousScanId: comparison.previousScanId, entries, items, verification: {
      baselineId: comparison.previousScanId, retestId: scanId,
      baselineRevision: comparison.previousRevision, retestRevision: comparison.currentRevision,
    } };
  }

  comparisonResolution(scanId: string, baselineScanId?: string): ComparisonResolution {
    return this.database.db.transaction(() => {
      const { previousScanId, entries } = this.comparisonResolutionState(scanId, baselineScanId);
      return { previousScanId, entries };
    });
  }

  resolveComparison(scanId: string, input: ComparisonResolveInput): ComparisonResolution {
    return this.database.db.transaction(() => {
      // Recalculate both the comparison and the latest vulnerability observations inside the write transaction.
      const { previousScanId, entries, items, verification } = this.comparisonResolutionState(scanId, input.previousScanId);
      const byFindingId = new Map(entries.map(entry => [entry.findingId, entry]));
      const updates = input.targets.map(target => {
        const entry = byFindingId.get(target.findingId);
        const item = entry?.vulnerabilityId ? items.get(entry.vulnerabilityId) : undefined;
        if (!entry?.eligible || !item) throw new InputError('RETEST_REQUIRED', 'A selected finding is no longer eligible for resolution. Refresh and review the latest retest.', 409);
        if (target.expectedUpdatedAt !== item.workflow.updatedAt) throw new InputError('WORKFLOW_CONFLICT', 'Workflow changed. Refresh and retry.', 409);
        return { entry, item, expectedUpdatedAt: target.expectedUpdatedAt };
      });
      for (const { entry, item, expectedUpdatedAt } of updates) {
        const workflow = this.save(item, { ...item.workflow, status: 'resolved', expectedUpdatedAt,
          reason: `Confirmed from comparable retest ${scanId} against ${previousScanId}` }, verification);
        entry.status = workflow.status;
        entry.updatedAt = workflow.updatedAt;
        entry.eligible = false;
        entry.reason = 'already_resolved';
      }
      return { previousScanId, entries };
    });
  }

  setCriticality(projectId: string, criticality: AssetCriticality) {
    const db = this.database.db;
    if (!db.select({ id: projects.id }).from(projects).where(eq(projects.id, projectId)).get()) throw new InputError('NOT_FOUND', 'Project not found', 404);
    db.insert(assetRisks).values({ projectId, criticality }).onConflictDoUpdate({ target: assetRisks.projectId, set: { criticality } }).run();
    return { projectId, criticality };
  }
}
