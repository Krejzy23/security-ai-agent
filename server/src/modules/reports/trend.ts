import { and, asc, count, eq, inArray, sql } from 'drizzle-orm';
import { gateSeverities, policyScannerSchema, type ProjectTrend, type TrendMeasurement } from '@appsec/shared';
import { projects, scans, scannerRuns, findings } from '../../db/schema/index.js';
import type { AppDatabase } from '../../db/client.js';
import { InputError } from '../projects/source.js';
import { hasCompleteChecks } from '../scans/comparison.js';

const emptyCounts = () => ({ total: 0, critical: 0, high: 0, medium: 0, low: 0, info: 0, unknown: 0 });
const terminal = ['completed', 'failed', 'cancelled'] as const;

export function projectTrend(database: AppDatabase, projectId: string): ProjectTrend {
  const { db } = database;
  if (!db.select({ id: projects.id }).from(projects).where(eq(projects.id, projectId)).get()) {
    throw new InputError('PROJECT_NOT_FOUND', 'Project not found', 404);
  }
  const scope = and(eq(scans.projectId, projectId), eq(scans.mode, 'static'), inArray(scans.status, [...terminal]));
  const history = db.select().from(scans).where(scope).orderBy(asc(scans.createdAt), sql`scans.rowid asc`).all();
  const runs = db.select({ run: scannerRuns }).from(scannerRuns).innerJoin(scans, eq(scans.id, scannerRuns.scanId)).where(scope).all();
  const totals = db.select({ runId: findings.scannerRunId, severity: findings.severity, count: count() })
    .from(findings).innerJoin(scannerRuns, eq(scannerRuns.id, findings.scannerRunId))
    .innerJoin(scans, eq(scans.id, scannerRuns.scanId)).where(scope)
    .groupBy(findings.scannerRunId, findings.severity).all();
  const countsByRun = new Map<string, ReturnType<typeof emptyCounts>>();
  for (const row of totals) {
    const counts = countsByRun.get(row.runId) ?? emptyCounts();
    counts[row.severity] = row.count;
    counts.total += row.count;
    countsByRun.set(row.runId, counts);
  }
  const runsByScan = new Map<string, (typeof scannerRuns.$inferSelect)[]>();
  for (const { run } of runs) {
    const members = runsByScan.get(run.scanId) ?? [];
    members.push(run);
    runsByScan.set(run.scanId, members);
  }
  return { projectId, scans: history.map(scan => {
    const members = runsByScan.get(scan.id) ?? [];
    const selected = [...new Set(scan.selectedScanners)].sort();
    const measurements = selected.flatMap(id => {
      const parsed = policyScannerSchema.safeParse(id);
      if (!parsed.success) return [];
      const scannerId = parsed.data;
      const matching = members.filter(run => run.scannerId === scannerId);
      const run = matching[0];
      const adapterRevision = run?.summary?.adapterRevision ?? 1;
      const measurement: TrendMeasurement | null = matching.length === 1 && run && !scan.sourceError &&
        hasCompleteChecks(run) && run.version && run.summary !== null && Number.isSafeInteger(adapterRevision) && adapterRevision > 0
        ? { counts: countsByRun.get(run.id) ?? emptyCounts(), coverage: [{ scannerId, version: run.version, adapterRevision }] }
        : null;
      return [{ scannerId, measurement }];
    });
    let all: TrendMeasurement | null = null;
    if (scan.status === 'completed' && selected.length > 0 && selected.length === scan.selectedScanners.length &&
        selected.length === members.length && selected.length === measurements.length && measurements.every(row => row.measurement !== null)) {
      all = { counts: emptyCounts(), coverage: [] };
      for (const { measurement } of measurements) {
        if (!measurement) continue;
        all.coverage.push(...measurement.coverage);
        all.counts.total += measurement.counts.total;
        for (const severity of gateSeverities) all.counts[severity] += measurement.counts[severity];
      }
    }
    return { scanId: scan.id, createdAt: scan.createdAt, branch: scan.sourceBranch,
      status: scan.status as typeof terminal[number], all, scanners: measurements };
  }) };
}
