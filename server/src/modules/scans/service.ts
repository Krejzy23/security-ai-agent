import { captureDependencies } from '../projects/dependencies.js';
import { dependencySnapshots } from '../../db/schema/index.js';
import { checkStillApproved, projectConfig } from '../projects/approvals.js';
import { randomUUID } from 'node:crypto';
import { eq, inArray, desc, sql } from 'drizzle-orm';
import type { AppDatabase } from '../../db/client.js';
import { projects, scans, scannerRuns, findings, pdfUsage, aiActions, memoryEntries, deletedScanAiUsage, cveMonitorRuns, cveSchedules } from '../../db/schema/index.js';
import type { Config } from '../../config/index.js';
import { InputError, approvedProject } from '../projects/source.js';
import { approvedRepository } from '../projects/github.js';
import { authorizeSource, withScanSource } from '../projects/source-manager.js';
import { auditProject, ScannerError } from '../scanners/runner.js';
import { normalizeAudit } from '../scanners/npm-audit.js';
import { runLocalScanner } from '../scanners/local-runner.js';
import { isLabScanner, remoteZapInputSchema } from '@appsec/shared';
import type { ScannerId, RemoteZapInput } from '@appsec/shared';
import { SecurityPolicyService } from '../security-policies/service.js';
import { labTarget, runLabScanner, runRemoteZap, runRemoteZapCrawl, zapSessionStatus, resetZapSession } from '../lab/runner.js';
import { findingZapDetails } from '../lab/zap-details.js';

type AuditOutput = Awaited<ReturnType<typeof auditProject>>;
type AuditAdapter = (...args: Parameters<typeof auditProject>) =>
  Promise<Omit<AuditOutput, 'licenses'> & { licenses?: AuditOutput['licenses'] }>;

export class ScanService {
  private active = new Map<string, AbortController>();
  private pending: string[] = [];
  private stopped = false;
  private resettingZap = false;
  private get gates() { return new SecurityPolicyService(this.database); }
  constructor(private database: AppDatabase, private config: Config, private audit: AuditAdapter = auditProject, private local = runLocalScanner, private source = withScanSource, private lab = runLabScanner, private remoteLab = runRemoteZap, private resetZap = resetZapSession, private remoteCrawl = runRemoteZapCrawl) {}

  recover() {
    const now = new Date().toISOString();
    this.database.db.transaction(tx => {
      tx.update(scannerRuns).set({ status: 'failed', safeError: 'Server restarted during scan', finishedAt: now }).where(inArray(scannerRuns.status, ['queued', 'running'])).run();
      tx.update(scans).set({ status: 'failed', finishedAt: now }).where(inArray(scans.status, ['queued', 'running'])).run();
    });
    this.gates.recover();
  }
  list() { return this.database.db.select().from(scans).orderBy(desc(scans.createdAt)).limit(200).all(); }
  get(id: string) {
    const scan = this.database.db.select().from(scans).where(eq(scans.id, id)).get();
    if (!scan) throw new InputError('NOT_FOUND', 'Scan not found', 404);
    const runs = this.database.db.select().from(scannerRuns).where(eq(scannerRuns.scanId, id)).all();
    return { ...scan, runs };
  }
  findings(id: string) {
    const scan = this.get(id);
    const runs = new Map(scan.runs.map(run => [run.id, run.scannerId]));
    if (!runs.size) return [];
    return this.database.db.select().from(findings).where(inArray(findings.scannerRunId, [...runs.keys()])).all().map(row => {
      const zap = findingZapDetails(row, runs.get(row.scannerRunId) ?? '', scan.labTargetUrl);
      const finding = { ...row, zapObservation: undefined };
      return zap ? { ...finding, title: zap.title, description: zap.description, zap } : finding;
    });
  }
  async start(projectId: string, selected: ScannerId[] = ['npm-audit'], branch?: string, githubConsent = false, labConsent = false, activeConsent = false, monitorRunId?: string, remoteZap?: RemoteZapInput, retest?: { baselineId: string; networkConsent: boolean }) {
    if (this.stopped || this.pending.length >= 20) throw new InputError('BUSY', 'Scan queue is full or shutting down', 503);
    const project = this.database.db.select().from(projects).where(eq(projects.id, projectId)).get();
    if (!project) throw new InputError('NOT_FOUND', 'Project not found', 404);
    const scope = projectConfig(this.database, this.config, project, branch);
    const retestOf = retest?.baselineId;
    if (retest && selected.some(id => id === 'npm-audit' || id === 'osv-scanner') && !retest.networkConsent)
      throw new InputError('NETWORK_CONSENT', 'A retest needs fresh consent for external dependency checks', 403);
    const lab = selected.find(isLabScanner);
    const remote = remoteZap === undefined ? undefined : remoteZapInputSchema.parse(remoteZap);
    if (remote) {
      if (!labConsent || selected.length !== 1 || lab !== (remote.crawlUrls ? 'zap-crawl' : 'zap-passive') || activeConsent || branch !== undefined || githubConsent || monitorRunId) {
        throw new InputError('LAB_CONSENT', 'Remote testing requires a separately approved passive ZAP scan or controlled crawl', 403);
      }
      await this.authorizeRemoteAsset(project, scope);
    } else if (lab) {
      if (!labConsent || selected.length !== 1 || project.sourceType !== 'local' || branch !== undefined || githubConsent) {
        throw new InputError('LAB_CONSENT', 'Select one isolated lab scanner on an authorized local project and explicitly approve the run', 403);
      }
      if ((lab === 'zap-active' || lab === 'mobsf-dynamic') && !activeConsent) throw new InputError('LAB_CONSENT', 'Active testing requires separate explicit consent', 403);
      labTarget(scope, project.sourceReference, lab);
    }
    const sourceBranch = remote ? null : await authorizeSource(project, scope, branch, githubConsent);
    if (this.stopped || this.pending.length >= 20) throw new InputError('BUSY', 'Scan queue is full or shutting down', 503);
    checkStillApproved(this.database, this.config, project);
    const id = randomUUID();
    this.database.db.transaction(tx => {
      if (retestOf) {
        const original = tx.select().from(scans).where(eq(scans.id, retestOf)).get();
        if (!original || original.projectId !== projectId || original.mode !== 'static' ||
            !['completed', 'failed', 'cancelled'].includes(original.status) || original.sourceBranch !== sourceBranch ||
            lab || remote || monitorRunId || original.selectedScanners.length !== selected.length ||
            !selected.every(scanner => original.selectedScanners.includes(scanner)) || new Set(selected).size !== selected.length)
          throw new InputError('RETEST_SCOPE', 'Retest requires the same asset, branch and scanner set as a finished static scan.', 409);
      }
      if (monitorRunId) {
        const monitor = tx.select().from(cveMonitorRuns).where(eq(cveMonitorRuns.id, monitorRunId)).get();
        const schedule = monitor && tx.select().from(cveSchedules).where(eq(cveSchedules.id, monitor.scheduleId)).get();
        if (!monitor || monitor.status !== 'starting' || !schedule?.enabled || schedule.consentAt !== monitor.consentAt || schedule.projectId !== projectId ||
            schedule.branch !== (sourceBranch ?? '') || schedule.sourceReference !== project.sourceReference || schedule.githubConsent !== githubConsent ||
            selected.length !== 1 || selected[0] !== 'osv-scanner' || labConsent || activeConsent) {
          throw new InputError('MONITOR_CONSENT', 'Monitoring authorization is no longer valid', 403);
        }
      }
      tx.insert(scans).values({ id, projectId, retestOf: retestOf ?? null, mode: lab ?? 'static', status: 'queued', selectedScanners: selected, sourceBranch, labTargetUrl: remote?.url ?? null, labTargetUrls: remote?.crawlUrls ?? null, createdAt: new Date().toISOString() }).run();
      for (const scannerId of selected) tx.insert(scannerRuns).values({ id: randomUUID(), scanId: id, scannerId, status: 'queued' }).run();
      if (monitorRunId) tx.update(cveMonitorRuns).set({ scanId: id, status: 'queued' }).where(eq(cveMonitorRuns.id, monitorRunId)).run();
      if (!lab) this.gates.bind(id, projectId);
    });
    this.pending.push(id);
    this.pump();
    return id;
  }
  private async authorizeRemoteAsset(project: typeof projects.$inferSelect, scope: Config) {
    if (project.sourceType === 'local') await approvedProject(project.sourceReference, scope.approvedRoots);
    else approvedRepository(project.sourceReference, project.defaultBranch ?? '', scope);
  }
  async zapSession() {
    const status = await zapSessionStatus(this.config);
    const busy = status.busy || this.resettingZap || this.active.size > 0 || this.pending.length > 0;
    return { ...status, busy, ready: status.ready && !busy };
  }
  async resetZapLab() {
    if (this.stopped || this.resettingZap || this.active.size || this.pending.length) {
      throw new InputError('LAB_BUSY', 'Wait for all AppSec scans to finish before resetting ZAP', 409);
    }
    this.resettingZap = true;
    try {
      return await this.resetZap(this.config);
    } finally {
      this.resettingZap = false;
      this.pump();
    }
  }
  private pump() {
    if (this.stopped || this.active.size || this.resettingZap) return;
    const id = this.pending.shift();
    if (!id) return;
    const controller = new AbortController();
    this.active.set(id, controller);
    void this.run(id, controller.signal).finally(() => {
      this.evaluateGate(id);
      this.active.delete(id);
      this.pump();
    });
  }
  private evaluateGate(id: string) {
    try { this.gates.evaluateBound(id); }
    catch { console.error('Security gate evaluation could not be persisted'); }
  }
  private async run(id: string, signal: AbortSignal) {
    const scan = this.get(id);
    const project = this.database.db.select().from(projects).where(eq(projects.id, scan.projectId)).get()!;
    const startedAt = new Date().toISOString();
    this.database.db.transaction(tx => {
      tx.update(scans).set({ status: 'running', startedAt }).where(eq(scans.id, id)).run();
    });
    try {
      checkStillApproved(this.database, this.config, project);
      const scope = projectConfig(this.database, this.config, project, scan.sourceBranch ?? undefined);
      if (scan.labTargetUrl) await this.authorizeRemoteAsset(project, scope);
      const failed = scan.labTargetUrl ? await this.runScanners(id, '', this.config, signal) : await this.source(project, scope, scan.sourceBranch, signal, async (root, revision) => {
        this.database.db.update(scans).set({ sourceRevision: revision }).where(eq(scans.id, id)).run();
        return this.runScanners(id, root, { ...this.config, approvedRoots: [root] }, signal);
      });
      if (signal.aborted) this.finish(id, 'cancelled', null);
      else this.database.db.update(scans).set({ status: failed ? 'failed' : 'completed', finishedAt: new Date().toISOString() }).where(eq(scans.id, id)).run();
    } catch (error) {
      const safeError = error instanceof InputError ? error.message : 'Source preparation or cleanup failed';
      this.database.db.update(scans).set({ sourceError: signal.aborted ? null : safeError }).where(eq(scans.id, id)).run();
      this.finish(id, signal.aborted ? 'cancelled' : 'failed', signal.aborted ? null : safeError);
    }
  }
  private async runScanners(id: string, root: string, config: Config, signal: AbortSignal) {
    const scan = this.get(id);
    const runs = scan.runs;
    let failed = false;
    for (const run of runs) {
      if (signal.aborted) break;
      this.database.db.update(scannerRuns).set({ status: 'running', startedAt: new Date().toISOString() }).where(eq(scannerRuns.id, run.id)).run();
      try {
        const onVersion = (version: string) => {
          this.database.db.update(scannerRuns).set({ version }).where(eq(scannerRuns.id, run.id)).run();
        };
        let inventory: import('@appsec/shared').DependencySnapshot | undefined;
        let normalized;
        if (scan.labTargetUrl && run.scannerId === 'zap-crawl' && scan.labTargetUrls) {
          normalized = await this.remoteCrawl(config, scan.labTargetUrl, scan.labTargetUrls, run.id, signal, onVersion);
        } else if (scan.labTargetUrl && run.scannerId === 'zap-passive') {
          normalized = await this.remoteLab(config, scan.labTargetUrl, run.id, signal, onVersion);
        } else if (isLabScanner(run.scannerId)) {
          normalized = await this.lab(run.scannerId, root, config, run.id, signal, onVersion);
        } else if (run.scannerId === 'npm-audit') {
          const output = await this.audit(root, config.approvedRoots, config.npmCliPath, signal, onVersion);
          normalized = normalizeAudit(output.stdout, output.code, output.packages, run.id);
          inventory = captureDependencies(id, output.packages, output.licenses, normalized.findings, config);
        } else if (run.scannerId === 'semgrep' || run.scannerId === 'gitleaks' || run.scannerId === 'osv-scanner' || run.scannerId === 'trivy-config') {
          normalized = await this.local(run.scannerId, root, config, run.id, signal, onVersion);
        } else {
          throw new InputError('SCANNER_UNAVAILABLE', 'Unknown scanner');
        }
        signal.throwIfAborted();
        const finishedAt = new Date().toISOString();
        this.database.db.transaction(tx => {
          if (inventory) tx.insert(dependencySnapshots).values({ scanId: id, inventory }).run();
          for (const finding of normalized.findings) tx.insert(findings).values(finding).run();
          tx.update(scannerRuns).set({ status: 'completed', summary: normalized.summary, finishedAt }).where(eq(scannerRuns.id, run.id)).run();
        });
      } catch (error) {
        failed = true;
        const safeError = error instanceof InputError || error instanceof ScannerError ? error.message : 'Scanner failed or returned invalid output';
        const status = signal.aborted ? 'cancelled' : error instanceof InputError && error.code === 'SCANNER_INCOMPATIBLE' ? 'skipped' : 'failed';
        this.database.db.update(scannerRuns).set({ status, safeError: signal.aborted ? null : safeError, finishedAt: new Date().toISOString() }).where(eq(scannerRuns.id, run.id)).run();
      }
    }
    return failed;
  }
  private finish(id: string, status: 'failed' | 'cancelled', safeError: string | null) {
    const finishedAt = new Date().toISOString();
    this.database.db.transaction(tx => {
      for (const run of this.get(id).runs.filter(run => ['queued', 'running'].includes(run.status))) {
        tx.update(scannerRuns).set({ status, safeError, finishedAt }).where(eq(scannerRuns.id, run.id)).run();
      }
      tx.update(scans).set({ status, finishedAt }).where(eq(scans.id, id)).run();
    });
  }
  cancel(id: string) {
    const scan = this.get(id);
    if (scan.status === 'queued') {
      this.pending = this.pending.filter(value => value !== id);
      this.finish(id, 'cancelled', null);
      this.evaluateGate(id);
    } else if (scan.status === 'running') this.active.get(id)?.abort();
    return this.get(id);
  }
  remove(id: string) {
    // Deletion and accounting changes are atomic, including the terminal-state check.
    return this.database.db.transaction(tx => {
      const scan = tx.select().from(scans).where(eq(scans.id, id)).get();
      if (!scan) throw new InputError('NOT_FOUND', 'Scan not found', 404);
      if (['queued', 'running'].includes(scan.status) || this.active.has(id)) {
        throw new InputError('SCAN_ACTIVE', 'Cancel the scan and wait for it to finish before deleting it', 409);
      }
      const monitoring = tx.select().from(cveMonitorRuns).where(eq(cveMonitorRuns.scanId, id)).get();
      if (monitoring && ['starting', 'queued', 'running'].includes(monitoring.status)) throw new InputError('MONITOR_PENDING', 'Wait for monitoring results to be recorded before deleting', 409);
      const summaries = tx.select().from(pdfUsage).where(eq(pdfUsage.scanId, id)).all();
      const actions = [
        ...tx.select().from(aiActions).where(eq(aiActions.scanId, id)).all(),
        ...summaries.map(row => ({
          ...row, status: row.finishedAt ? 'completed' : 'running', provider: 'ollama' as const,
          estimatedCostMicros: 0, reservedCostMicros: 0,
        })),
      ];
      if (actions.some(action => action.status === 'running')) {
        throw new InputError('AI_BUSY', 'Wait for the AI analysis to finish before deleting the scan', 409);
      }
      for (const action of actions) {
        if (!action.approvedAt) continue;
        const usage = {
          day: action.approvedAt.slice(0, 10), provider: action.provider, model: action.model,
          actualInput: action.inputTokens ?? 0, actualOutput: action.outputTokens ?? 0,
          chargedTokens: (action.inputTokens ?? action.estimatedInputTokens) + (action.outputTokens ?? action.maxOutputTokens),
          costMicros: action.estimatedCostMicros ?? action.reservedCostMicros,
          unknownCalls: action.inputTokens === null || action.outputTokens === null ? 1 : 0,
        };
        tx.insert(deletedScanAiUsage).values(usage).onConflictDoUpdate({
          target: [deletedScanAiUsage.day, deletedScanAiUsage.provider, deletedScanAiUsage.model],
          set: {
            actualInput: sql`${deletedScanAiUsage.actualInput} + ${usage.actualInput}`,
            actualOutput: sql`${deletedScanAiUsage.actualOutput} + ${usage.actualOutput}`,
            chargedTokens: sql`${deletedScanAiUsage.chargedTokens} + ${usage.chargedTokens}`,
            costMicros: sql`${deletedScanAiUsage.costMicros} + ${usage.costMicros}`,
            unknownCalls: sql`${deletedScanAiUsage.unknownCalls} + ${usage.unknownCalls}`,
          },
        }).run();
      }
      tx.delete(memoryEntries).where(eq(memoryEntries.scanId, id)).run();
      tx.delete(aiActions).where(eq(aiActions.scanId, id)).run();
      const runs = tx.select({ id: scannerRuns.id }).from(scannerRuns).where(eq(scannerRuns.scanId, id));
      tx.delete(findings).where(inArray(findings.scannerRunId, runs)).run();
      tx.delete(scannerRuns).where(eq(scannerRuns.scanId, id)).run();
      tx.delete(scans).where(eq(scans.id, id)).run();
      return { id };
    });
  }
  async shutdown() {
    this.stopped = true;
    for (const id of this.pending.splice(0)) { this.finish(id, 'cancelled', null); this.evaluateGate(id); }
    for (const controller of this.active.values()) controller.abort();
    while (this.active.size || this.resettingZap) await new Promise(resolve => setTimeout(resolve, 25));
  }
}
