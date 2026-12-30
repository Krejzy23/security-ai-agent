import { randomUUID } from 'node:crypto';
import { sql, and, count, desc, eq, inArray, isNull } from 'drizzle-orm';
import { gateSeverities, staticPolicyScanners, type GateHistoryFilter, type GateOverview, type GateCheck, type GateEvaluation, type GateResult, type ScanGate, type SecurityPolicyConfig, type SecurityPolicyInput } from '@appsec/shared';
import type { AppDatabase } from '../../db/client.js';
import { ciRunImports, findings, projects, scans, scannerRuns, scanPolicyBindings, securityGateEvaluations, securityPolicies } from '../../db/schema/index.js';
import { InputError } from '../projects/source.js';
import { comparableRuns, hasCompleteChecks, previousTerminalScan } from '../scans/comparison.js';

type Scan = typeof scans.$inferSelect;
type Run = typeof scannerRuns.$inferSelect;
type Policy = typeof securityPolicies.$inferSelect;
type Candidate = Pick<typeof findings.$inferSelect, 'id' | 'fingerprint' | 'severity' | 'category'> & { scannerId: string };
const terminal: Scan['status'][] = ['completed', 'failed', 'cancelled'];
const checkComplete = (run: Run) => hasCompleteChecks(run) && run.version !== null && run.summary !== null;
const candidateKey = (finding: Candidate) => JSON.stringify([finding.scannerId, finding.fingerprint]);
const missingOutcome = (config: SecurityPolicyConfig) => config.blockIncomplete ? 'failed' : 'inconclusive';

function check(code: GateCheck['code'], label: string, outcome: GateCheck['outcome'], detail: string, actual: number | null = null, limit: number | null = null, evidence: Candidate[] = []): GateCheck {
  return { code, label, outcome, detail, actual, limit, findingIds: evidence.slice(0, 20).map(row => row.id) };
}
function oneCompleteRun(runs: Run[], scannerId: string) {
  const matching = runs.filter(run => run.scannerId === scannerId);
  return matching.length === 1 && checkComplete(matching[0]!) ? matching[0] : undefined;
}
function deduplicate(rows: Candidate[]) {
  return [...new Map(rows.map(row => [candidateKey(row), row])).values()];
}

export class SecurityPolicyService {
  constructor(private database: AppDatabase) {}

  private getProject(id: string) {
    const project = this.database.db.select({ id: projects.id }).from(projects).where(eq(projects.id, id)).get();
    if (!project) throw new InputError('NOT_FOUND', 'Project not found', 404);
    return project;
  }
  private getScan(id: string) {
    const scan = this.database.db.select().from(scans).where(eq(scans.id, id)).get();
    if (!scan) throw new InputError('NOT_FOUND', 'Scan not found', 404);
    return scan;
  }
  private latestPolicy(projectId: string) {
    return this.database.db.select().from(securityPolicies).where(eq(securityPolicies.projectId, projectId)).orderBy(desc(securityPolicies.version)).limit(1).get() ?? null;
  }
  policies(projectId: string, offset = 0) {
    this.getProject(projectId);
    const db = this.database.db;
    return { current: this.latestPolicy(projectId), versions: db.select().from(securityPolicies).where(eq(securityPolicies.projectId, projectId)).orderBy(desc(securityPolicies.version)).limit(50).offset(offset).all(),
      total: db.select({ total: count() }).from(securityPolicies).where(eq(securityPolicies.projectId, projectId)).get()!.total };
  }
  savePolicy(projectId: string, input: SecurityPolicyInput) {
    const db = this.database.db;
    return db.transaction(() => {
      this.getProject(projectId);
      const current = this.latestPolicy(projectId);
      if ((current?.version ?? null) !== input.expectedVersion) throw new InputError('POLICY_CONFLICT', 'Policy changed. Refresh and retry.', 409);
      const policy: Policy = { id: randomUUID(), projectId, version: (current?.version ?? 0) + 1, enabled: input.enabled, config: input.config, createdAt: new Date().toISOString() };
      db.insert(securityPolicies).values(policy).run();
      return policy;
    });
  }

  bind(scanId: string, projectId: string) {
    const policy = this.latestPolicy(projectId);
    if (policy?.enabled) this.database.db.insert(scanPolicyBindings).values({ scanId, policyId: policy.id }).run();
  }
  private bound(scanId: string) {
    return this.database.db.select({ policy: securityPolicies }).from(scanPolicyBindings).innerJoin(securityPolicies, eq(scanPolicyBindings.policyId, securityPolicies.id))
      .where(eq(scanPolicyBindings.scanId, scanId)).get()?.policy ?? null;
  }
  private runRows(scanId: string) {
    return this.database.db.select().from(scannerRuns).where(eq(scannerRuns.scanId, scanId)).all();
  }
  private candidateRows(scanId: string) {
    return deduplicate(this.database.db.select({ id: findings.id, fingerprint: findings.fingerprint, category: findings.category, severity: findings.severity, scannerId: scannerRuns.scannerId })
      .from(findings).innerJoin(scannerRuns, eq(findings.scannerRunId, scannerRuns.id))
      .where(and(eq(scannerRuns.scanId, scanId), eq(scannerRuns.status, 'completed'))).orderBy(scannerRuns.scannerId, findings.fingerprint, findings.id).all());
  }

  private evaluateResult(scan: Scan, config: SecurityPolicyConfig): GateResult {
    const runs = this.runRows(scan.id);
    const selected = [...new Set(scan.selectedScanners)];
    const coverageComplete = scan.status === 'completed' && scan.sourceError === null && selected.length > 0 && selected.length === scan.selectedScanners.length &&
      runs.length === selected.length && selected.every(id => (staticPolicyScanners as readonly string[]).includes(id) && oneCompleteRun(runs, id));
    const checks: GateCheck[] = [check('coverage', 'Scan coverage', coverageComplete ? 'passed' : missingOutcome(config),
      coverageComplete ? 'All selected static scanner runs completed with known versions and complete checks.' : 'The scan failed, was cancelled, or contains missing, partial or inconclusive scanner runs.')];
    for (const id of config.requiredScanners) {
      const complete = selected.includes(id) && !!oneCompleteRun(runs, id);
      checks.push(check('required_scanner', `Required scanner: ${id}`, complete ? 'passed' : 'failed', complete ? 'Required scanner completed.' : 'Required scanner was not selected or did not complete successfully.'));
    }
    const all = this.candidateRows(scan.id);
    if (config.blockSecrets) {
      const evidence = all.filter(row => row.category === 'secret' || row.scannerId === 'gitleaks');
      const complete = selected.includes('gitleaks') && !!oneCompleteRun(runs, 'gitleaks');
      checks.push(check('secrets', 'Block reported secrets', evidence.length || !complete ? 'failed' : 'passed',
        evidence.length ? 'Scanner-reported potential secrets exceed the allowed count.' : complete ? 'No secret findings were reported by the completed Gitleaks run.' : 'A complete Gitleaks run is required to evaluate secrets.', evidence.length, 0, evidence));
    }
    let candidates = all;
    let baselineScanId: string | null = null;
    let comparableScanners: string[] = [];
    let excludedScanners: string[] = [];
    let comparableCoverage = true;
    if (config.findingScope === 'new' && Object.values(config.limits).some(limit => limit !== null)) {
      const previous = previousTerminalScan(this.database, scan);
      baselineScanId = previous?.id ?? null;
      if (previous?.status === 'completed' && previous.sourceError === null) {
        const oldRuns = this.runRows(previous.id);
        comparableScanners = selected.filter(id => {
          const before = oneCompleteRun(oldRuns, id), after = oneCompleteRun(runs, id);
          return !!before && !!after && previous.selectedScanners.includes(id) && comparableRuns(before, after);
        });
        const old = new Set(this.candidateRows(previous.id).filter(row => comparableScanners.includes(row.scannerId)).map(candidateKey));
        candidates = all.filter(row => comparableScanners.includes(row.scannerId) && !old.has(candidateKey(row)));
      } else candidates = [];
      excludedScanners = selected.filter(id => !comparableScanners.includes(id));
      comparableCoverage = !!previous && selected.length > 0 && excludedScanners.length === 0;
      checks.push(check('baseline', 'Comparable previous scan', comparableCoverage ? 'passed' : missingOutcome(config), comparableCoverage ? 'Previous terminal scan on the same asset and branch has matching completed scanner versions and adapter scopes.' : 'A comparable completed previous scan is missing for at least one selected scanner. Counts are limited to comparable scanner scopes.'));
    }
    for (const severity of gateSeverities) {
      const limit = config.limits[severity];
      if (limit === null) continue;
      const evidence = candidates.filter(row => row.severity === severity);
      const violation = evidence.length > limit;
      const complete = coverageComplete && comparableCoverage;
      checks.push(check('severity_limit', `${config.findingScope === 'new' ? 'New' : 'Reported'} ${severity} findings`, violation ? 'failed' : complete ? 'passed' : 'inconclusive',
        violation ? 'Reported finding count exceeds the configured limit.' : complete ? 'Reported finding count is within the configured limit.' : 'Incomplete coverage prevents a reliable pass for this limit.', evidence.length, limit, evidence));
    }
    return { outcome: checks.some(row => row.outcome === 'failed') ? 'failed' : checks.some(row => row.outcome === 'inconclusive') ? 'inconclusive' : 'passed', checks, baselineScanId, comparableScanners, excludedScanners };
  }

  overview(): GateOverview {
    const db = this.database.db;
    return db.transaction(() => db.select({ id: projects.id }).from(projects).all().map(({ id }) => {
      const policy = this.latestPolicy(id);
      const scan = db.select({ id: scans.id, createdAt: scans.createdAt, revision: scans.sourceRevision, status: scans.status })
        .from(scans).where(and(eq(scans.projectId, id), eq(scans.mode, 'static')))
        .orderBy(desc(scans.createdAt), sql`scans.rowid desc`).limit(1).get() ?? null;
      const imported = db.select().from(ciRunImports).where(eq(ciRunImports.projectId, id))
        .orderBy(desc(ciRunImports.importedAt), desc(ciRunImports.id)).limit(1).get();
      const ci = imported ? {
        importedAt: imported.importedAt, version: imported.result.policyVersion, revision: imported.result.revision,
        current: !!policy?.enabled && policy.id === imported.result.policyId, outcome: imported.result.outcome,
      } : null;
      const row = { projectId: id, policy, scan, ci };
      if (!policy) return { ...row, state: 'missing_policy' as const };
      if (!policy.enabled) return { ...row, state: 'disabled' as const };
      if (!scan) return { ...row, state: 'no_scan' as const };
      if (!terminal.includes(scan.status)) return { ...row, state: 'pending' as const };
      const recorded = db.select({
        policyId:securityGateEvaluations.policyId,
        verdict:sql<GateResult['outcome']>`json_extract(${securityGateEvaluations.result}, '$.outcome')`,
      }).from(securityGateEvaluations).where(eq(securityGateEvaluations.scanId,scan.id)).all();
      const match = recorded.find(entry => entry.policyId === policy.id);
      if (match) return { ...row, state: match.verdict };
      return { ...row, state: recorded.length ? 'outdated' as const : 'unevaluated' as const };
    }));
  }

  preview(projectId: string, config: SecurityPolicyConfig) {
    this.getProject(projectId);
    const scan = this.database.db.select().from(scans)
      .where(and(eq(scans.projectId, projectId), eq(scans.mode, 'static'), inArray(scans.status, terminal)))
      .orderBy(desc(scans.createdAt), sql`scans.rowid desc`).limit(1).get();
    if (!scan) throw new InputError('GATE_PENDING', 'A finished static scan is required for preview', 409);
    const policy = this.latestPolicy(projectId);
    const previous = policy?.enabled ? this.database.db.select({result:securityGateEvaluations.result})
      .from(securityGateEvaluations).where(and(eq(securityGateEvaluations.scanId, scan.id),
        eq(securityGateEvaluations.policyId, policy.id))).get() : null;
    return {
      scanId: scan.id, createdAt: scan.createdAt, result: this.evaluateResult(scan, config),
      recorded: policy?.enabled && previous ? { version:policy.version, outcome:previous.result.outcome } : null,
    };
  }

  private evaluationRows(scanId?: string, offset = 0, filter: GateHistoryFilter = {}) {
    const db = this.database.db;
    const query = db.select({ evaluation: securityGateEvaluations, policy: securityPolicies, projectId: scans.projectId })
      .from(securityGateEvaluations).innerJoin(securityPolicies, eq(securityGateEvaluations.policyId, securityPolicies.id)).innerJoin(scans, eq(securityGateEvaluations.scanId, scans.id));
    const rows = scanId ? query.where(eq(securityGateEvaluations.scanId, scanId)).orderBy(desc(securityGateEvaluations.evaluatedAt), desc(securityGateEvaluations.id)).all() : query.where(this.historyWhere(filter)).orderBy(desc(securityGateEvaluations.evaluatedAt), desc(securityGateEvaluations.id)).limit(50).offset(offset).all();
    return rows.map(({ evaluation, policy, projectId }): GateEvaluation => ({ id: evaluation.id, scanId: evaluation.scanId, projectId, origin: evaluation.origin, evaluatedAt: evaluation.evaluatedAt, policy, result: evaluation.result }));
  }
  gate(scanId: string): ScanGate {
    const scan = this.getScan(scanId);
    const boundPolicy = this.bound(scanId);
    const latest = this.latestPolicy(scan.projectId);
    const activePolicy = latest?.enabled ? latest : null;
    const evaluations = this.evaluationRows(scanId);
    const primaryEvaluation = boundPolicy ? evaluations.find(row => row.policy.id === boundPolicy.id) ?? null : evaluations[0] ?? null;
    const state = scan.mode !== 'static' ? 'not_applicable' : !terminal.includes(scan.status) ? 'pending' : primaryEvaluation ? primaryEvaluation.result.outcome : boundPolicy || activePolicy ? 'unevaluated' : 'not_configured';
    return { scanId, projectId: scan.projectId, state, boundPolicy, activePolicy, primaryEvaluation, evaluations };
  }
  private historyWhere(filter: GateHistoryFilter) {
    return and(
      filter.projectId ? eq(scans.projectId, filter.projectId) : undefined,
      filter.origin ? eq(securityGateEvaluations.origin, filter.origin) : undefined,
      filter.outcome ? sql`json_extract(${securityGateEvaluations.result}, '$.outcome') = ${filter.outcome}` : undefined,
    );
  }
  history(offset = 0, filter: GateHistoryFilter = {}) {
    return { evaluations: this.evaluationRows(undefined, offset, filter),
      total: this.database.db.select({ total: count() }).from(securityGateEvaluations)
        .innerJoin(scans, eq(scans.id, securityGateEvaluations.scanId)).where(this.historyWhere(filter)).get()!.total };
  }

  evaluate(scanId: string, policyId: string, origin: 'automatic' | 'manual' = 'manual') {
    const db = this.database.db;
    return db.transaction((): GateEvaluation => {
      const scan = this.getScan(scanId);
      if (scan.mode !== 'static') throw new InputError('GATE_SCOPE', 'Security policies apply to static scans only', 409);
      if (!terminal.includes(scan.status)) throw new InputError('GATE_PENDING', 'Wait for the scan to finish', 409);
      const policy = db.select().from(securityPolicies).where(and(eq(securityPolicies.id, policyId), eq(securityPolicies.projectId, scan.projectId))).get();
      if (!policy?.enabled) throw new InputError('NOT_FOUND', 'Enabled policy version not found for this project', 404);
      const existing = db.select().from(securityGateEvaluations).where(and(eq(securityGateEvaluations.scanId, scanId), eq(securityGateEvaluations.policyId, policyId))).get();
      if (existing) return { id: existing.id, scanId, projectId: scan.projectId, policy, origin: existing.origin, evaluatedAt: existing.evaluatedAt, result: existing.result };
      let result: GateResult;
      try { result = this.evaluateResult(scan, policy.config); }
      catch { result = { outcome: 'inconclusive', checks: [check('evaluation_error', 'Evaluation unavailable', 'inconclusive', 'Security policy could not be evaluated safely.')], baselineScanId: null, comparableScanners: [], excludedScanners: [] }; }
      const evaluatedAt = new Date().toISOString(), id = randomUUID();
      db.insert(securityGateEvaluations).values({ id, scanId, policyId, origin, evaluatedAt, result }).run();
      return { id, scanId, projectId: scan.projectId, policy, origin, evaluatedAt, result };
    });
  }
  evaluateBound(scanId: string) {
    const policy = this.bound(scanId);
    if (!policy) return;
    const scan = this.getScan(scanId);
    if (terminal.includes(scan.status)) this.evaluate(scanId, policy.id, 'automatic');
  }
  recover() {
    const missing = this.database.db.select({ scanId: scanPolicyBindings.scanId }).from(scanPolicyBindings).innerJoin(scans, eq(scanPolicyBindings.scanId, scans.id))
      .leftJoin(securityGateEvaluations, and(eq(securityGateEvaluations.scanId, scanPolicyBindings.scanId), eq(securityGateEvaluations.policyId, scanPolicyBindings.policyId)))
      .where(and(inArray(scans.status, ['completed', 'failed', 'cancelled']), isNull(securityGateEvaluations.id))).all();
    for (const row of missing) this.evaluateBound(row.scanId);
  }
}
