import { randomUUID } from 'node:crypto';
import { eq, inArray, desc } from 'drizzle-orm';
import type { AppDatabase } from '../../db/client.js';
import { projects, scans, scannerRuns, findings } from '../../db/schema/index.js';
import type { Config } from '../../config/index.js';
import { InputError, approvedProject } from '../projects/source.js';
import { auditProject, ScannerError } from '../scanners/runner.js';
import { normalizeAudit } from '../scanners/npm-audit.js';
import { runLocalScanner } from '../scanners/local-runner.js';
import type { ScannerId } from '@appsec/shared';

export class ScanService {
  private active = new Map<string, AbortController>();
  private pending: string[] = [];
  private stopped = false;
  constructor(private database: AppDatabase, private config: Config, private audit = auditProject, private local = runLocalScanner) {}

  recover() {
    const now = new Date().toISOString();
    this.database.db.transaction(tx => {
      tx.update(scannerRuns).set({ status: 'failed', safeError: 'Server restarted during scan', finishedAt: now }).where(inArray(scannerRuns.status, ['queued', 'running'])).run();
      tx.update(scans).set({ status: 'failed', finishedAt: now }).where(inArray(scans.status, ['queued', 'running'])).run();
    });
  }
  list() { return this.database.db.select().from(scans).orderBy(desc(scans.createdAt)).limit(200).all(); }
  get(id: string) {
    const scan = this.database.db.select().from(scans).where(eq(scans.id, id)).get();
    if (!scan) throw new InputError('NOT_FOUND', 'Scan not found', 404);
    const runs = this.database.db.select().from(scannerRuns).where(eq(scannerRuns.scanId, id)).all();
    return { ...scan, runs };
  }
  findings(id: string) {
    const runIds = this.get(id).runs.map(run => run.id);
    return runIds.length ? this.database.db.select().from(findings).where(inArray(findings.scannerRunId, runIds)).all() : [];
  }
  async start(projectId: string, selected: ScannerId[] = ['npm-audit']) {
    if (this.stopped || this.pending.length >= 20) throw new InputError('BUSY', 'Scan queue is full or shutting down', 503);
    const project = this.database.db.select().from(projects).where(eq(projects.id, projectId)).get();
    if (!project) throw new InputError('NOT_FOUND', 'Project not found', 404);
    await approvedProject(project.sourceReference, this.config.approvedRoots);
    if (this.stopped || this.pending.length >= 20) throw new InputError('BUSY', 'Scan queue is full or shutting down', 503);
    const id = randomUUID();
    this.database.db.transaction(tx => {
      tx.insert(scans).values({ id, projectId, mode: 'static', status: 'queued', selectedScanners: selected, createdAt: new Date().toISOString() }).run();
      for (const scannerId of selected) tx.insert(scannerRuns).values({ id: randomUUID(), scanId: id, scannerId, status: 'queued' }).run();
    });
    this.pending.push(id);
    this.pump();
    return id;
  }
  private pump() {
    if (this.stopped || this.active.size) return;
    const id = this.pending.shift();
    if (!id) return;
    const controller = new AbortController();
    this.active.set(id, controller);
    void this.run(id, controller.signal).finally(() => {
      this.active.delete(id);
      this.pump();
    });
  }
  private async run(id: string, signal: AbortSignal) {
    const runs = this.get(id).runs;
    const project = this.database.db.select().from(projects).where(eq(projects.id, this.get(id).projectId)).get()!;
    const startedAt = new Date().toISOString();
    this.database.db.transaction(tx => {
      tx.update(scans).set({ status: 'running', startedAt }).where(eq(scans.id, id)).run();
    });
    let failed = false;
    for (const run of runs) {
      if (signal.aborted) break;
      this.database.db.update(scannerRuns).set({ status: 'running', startedAt: new Date().toISOString() }).where(eq(scannerRuns.id, run.id)).run();
      try {
        const onVersion = (version: string) => {
          this.database.db.update(scannerRuns).set({ version }).where(eq(scannerRuns.id, run.id)).run();
        };
        let normalized;
        if (run.scannerId === 'npm-audit') {
          const output = await this.audit(project.sourceReference, this.config.approvedRoots, this.config.npmCliPath, signal, onVersion);
          normalized = normalizeAudit(output.stdout, output.code, output.packages, run.id);
        } else if (run.scannerId === 'semgrep' || run.scannerId === 'gitleaks') {
          normalized = await this.local(run.scannerId, project.sourceReference, this.config, run.id, signal, onVersion);
        } else {
          throw new InputError('SCANNER_UNAVAILABLE', 'Unknown scanner');
        }
        signal.throwIfAborted();
        const finishedAt = new Date().toISOString();
        this.database.db.transaction(tx => {
          for (const finding of normalized.findings) tx.insert(findings).values(finding).run();
          tx.update(scannerRuns).set({ status: 'completed', summary: normalized.summary, finishedAt }).where(eq(scannerRuns.id, run.id)).run();
        });
      } catch (error) {
        failed = true;
        const safeError = error instanceof InputError || error instanceof ScannerError ? error.message : 'Scanner failed or returned invalid output';
        this.database.db.update(scannerRuns).set({ status: signal.aborted ? 'cancelled' : 'failed', safeError: signal.aborted ? null : safeError, finishedAt: new Date().toISOString() }).where(eq(scannerRuns.id, run.id)).run();
      }
    }
    if (signal.aborted) {
      this.finish(id, 'cancelled', null);
      return;
    }
    this.database.db.update(scans).set({ status: failed ? 'failed' : 'completed', finishedAt: new Date().toISOString() }).where(eq(scans.id, id)).run();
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
    } else if (scan.status === 'running') this.active.get(id)?.abort();
    return this.get(id);
  }
  async shutdown() {
    this.stopped = true;
    for (const id of this.pending.splice(0)) this.finish(id, 'cancelled', null);
    for (const controller of this.active.values()) controller.abort();
    while (this.active.size) await new Promise(resolve => setTimeout(resolve, 25));
  }
}
