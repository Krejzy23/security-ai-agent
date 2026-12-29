import { and, desc, eq, inArray, isNull, lt, or, sql } from 'drizzle-orm';
import type { AppDatabase } from '../../db/client.js';
import { scans, scannerRuns } from '../../db/schema/index.js';

type Run = Pick<typeof scannerRuns.$inferSelect, 'status' | 'version' | 'summary'>;
export function hasCompleteChecks(run: Run) {
  return run.status === 'completed' && (run.summary?.exceptions ?? 0) === 0;
}
export function comparableRuns(before: Run, after: Run) {
  return hasCompleteChecks(before) && hasCompleteChecks(after) && !!before.version && before.version === after.version &&
    (before.summary?.adapterRevision ?? 1) === (after.summary?.adapterRevision ?? 1);
}
export function earlierThan(scan: typeof scans.$inferSelect) {
  return or(lt(scans.createdAt, scan.createdAt), and(eq(scans.createdAt, scan.createdAt), sql`scans.rowid < (select rowid from scans where id = ${scan.id})`));
}
export function previousTerminalScan(database: AppDatabase, scan: typeof scans.$inferSelect) {
  return database.db.select().from(scans).where(and(eq(scans.projectId, scan.projectId), eq(scans.mode, scan.mode),
    scan.sourceBranch === null ? isNull(scans.sourceBranch) : eq(scans.sourceBranch, scan.sourceBranch),
    earlierThan(scan),
    inArray(scans.status, ['completed', 'failed', 'cancelled'])))
    .orderBy(desc(scans.createdAt), sql`scans.rowid desc`).limit(1).get();
}
