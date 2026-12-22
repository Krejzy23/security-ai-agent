import { randomUUID } from 'node:crypto';
import { and, desc, eq, sql } from 'drizzle-orm';
import type { z } from 'zod';
import type { findingReviewSchema, aiFeedbackSchema, projectNoteSchema, testObservationSchema } from '@appsec/shared';
import type { AppDatabase } from '../../db/client.js';
import { memoryEntries, findings, scans, scannerRuns, aiActions, projects } from '../../db/schema/index.js';
import type { Config } from '../../config/index.js';
import { InputError } from '../projects/source.js';
import { redactText } from '../ai/context.js';
import { evaluatePriorities } from './evaluation.js';
import type { LabeledPrediction } from './evaluation.js';

type Entry = typeof memoryEntries.$inferSelect;
const latestOrder = [desc(memoryEntries.createdAt), sql`memory_entries.rowid desc`] as const;

function findingScope(database: AppDatabase, scanId: string, findingId: string) {
  const row = database.db.select({ finding: findings, scan: scans, run: scannerRuns })
    .from(findings).innerJoin(scannerRuns, eq(findings.scannerRunId, scannerRuns.id))
    .innerJoin(scans, eq(scannerRuns.scanId, scans.id))
    .where(and(eq(scans.id, scanId), eq(findings.id, findingId))).get();
  if (!row) throw new InputError('NOT_FOUND', 'Finding is not part of this scan', 404);
  if (row.run.status !== 'completed' || ['running', 'queued'].includes(row.scan.status)) throw new InputError('REVIEW_STATE', 'Review only saved findings from finished scans', 409);
  return row;
}

export class MemoryService {
  constructor(private database: AppDatabase, private config: Config) {}

  private note(value: string) {
    return redactText(value, [this.config.ai.openaiKey, this.config.githubToken]).slice(0, 1500);
  }
  private requireProject(projectId: string) {
    if (!this.database.db.select({ id: projects.id }).from(projects).where(eq(projects.id, projectId)).get()) throw new InputError('NOT_FOUND', 'Project not found', 404);
  }
  private insert(values: typeof memoryEntries.$inferInsert) {
    this.database.db.insert(memoryEntries).values(values).run();
    return this.get(values.id);
  }
  private get(id: string) {
    const row = this.database.db.select({ entry: memoryEntries, sourceRevision: scans.sourceRevision, scannerId: scannerRuns.scannerId })
      .from(memoryEntries).leftJoin(scans, eq(scans.id, memoryEntries.scanId))
      .leftJoin(findings, eq(findings.id, memoryEntries.findingId)).leftJoin(scannerRuns, eq(scannerRuns.id, findings.scannerRunId))
      .where(eq(memoryEntries.id, id)).get();
    if (!row) throw new InputError('NOT_FOUND', 'Memory entry not found', 404);
    return { ...row.entry, sourceRevision: row.sourceRevision, scannerId: row.scannerId };
  }
  review(input: z.infer<typeof findingReviewSchema>) {
    const scope = findingScope(this.database, input.scanId, input.findingId);
    const entryId = randomUUID();
    this.database.db.transaction(tx => {
      tx.insert(memoryEntries).values({
        id: entryId, kind: 'finding_review', projectId: scope.scan.projectId, scanId: input.scanId, findingId: input.findingId,
        verdict: input.verdict, expectedPriority: input.expectedPriority, note: this.note(input.note),
        remembered: input.remember && input.verdict !== 'unreviewed', createdAt: new Date().toISOString(),
      }).run();
      tx.update(findings).set({ reviewStatus: input.verdict }).where(eq(findings.id, input.findingId)).run();
    });
    return this.get(entryId);
  }
  feedback(input: z.infer<typeof aiFeedbackSchema>) {
    const action = this.database.db.select().from(aiActions).where(eq(aiActions.id, input.actionId)).get();
    if (!action || action.status !== 'completed' || !action.result) throw new InputError('REVIEW_STATE', 'Only completed AI assessments can be reviewed', 409);
    const scope = findingScope(this.database, action.scanId, action.findingId);
    return this.insert({
      id: randomUUID(), kind: 'ai_feedback', projectId: scope.scan.projectId, scanId: action.scanId, findingId: action.findingId,
      actionId: action.id, expectedPriority: input.expectedPriority, rating: input.rating, note: this.note(input.note),
      remembered: input.remember, createdAt: new Date().toISOString(),
    });
  }
  projectNote(input: z.infer<typeof projectNoteSchema>) {
    this.requireProject(input.projectId);
    return this.insert({ id: randomUUID(), kind: 'project_note', projectId: input.projectId, note: this.note(input.note), remembered: false, createdAt: new Date().toISOString() });
  }
  testObservation(input: z.infer<typeof testObservationSchema>) {
    const scope = findingScope(this.database, input.scanId, input.findingId);
    return this.insert({
      id: randomUUID(), kind: 'test_observation', projectId: scope.scan.projectId, scanId: input.scanId, findingId: input.findingId,
      outcome: input.outcome, note: this.note(input.note), remembered: input.remember, createdAt: new Date().toISOString(),
    });
  }
  revoke(id: string) {
    const entry = this.get(id);
    if (!entry.remembered || entry.revokedAt) throw new InputError('MEMORY_STATE', 'Memory entry is not active', 409);
    this.database.db.update(memoryEntries).set({ revokedAt: new Date().toISOString() }).where(eq(memoryEntries.id, id)).run();
    return this.get(id);
  }
  list(projectId: string, offset = 0) {
    this.requireProject(projectId);
    return this.database.db.select({ entry: memoryEntries, sourceRevision: scans.sourceRevision, scannerId: scannerRuns.scannerId })
      .from(memoryEntries).leftJoin(scans, eq(scans.id, memoryEntries.scanId))
      .leftJoin(findings, eq(findings.id, memoryEntries.findingId)).leftJoin(scannerRuns, eq(scannerRuns.id, findings.scannerRunId))
      .where(eq(memoryEntries.projectId, projectId)).orderBy(...latestOrder).limit(100).offset(offset).all()
      .map(row => ({ ...row.entry, sourceRevision: row.sourceRevision, scannerId: row.scannerId }));
  }
  evaluate(projectId: string) {
    this.requireProject(projectId);
    // Keep the latest explicit per-action feedback label, including retractions/unknown labels.
    const rows = this.database.db.select({ entry: memoryEntries, action: aiActions })
      .from(memoryEntries).innerJoin(aiActions, eq(memoryEntries.actionId, aiActions.id))
      .where(and(eq(memoryEntries.projectId, projectId), eq(memoryEntries.kind, 'ai_feedback'), eq(aiActions.status, 'completed')))
      .orderBy(...latestOrder).all();
    const seen = new Set<string>();
    let excludedUnknownLabels = 0;
    const groups = new Map<string, { provider: string; model: string; memory: boolean; pairs: LabeledPrediction[] }>();
    for (const { entry, action } of rows) {
      if (seen.has(action.id)) continue;
      seen.add(action.id);
      if (!entry.expectedPriority || entry.expectedPriority === 'unknown' || !action.result) { excludedUnknownLabels++; continue; }
      const memory = action.memoryEntryIds.length > 0;
      const key = JSON.stringify([action.provider, action.model, memory]);
      const group = groups.get(key) ?? { provider: action.provider, model: action.model, memory, pairs: [] };
      group.pairs.push({ expected: entry.expectedPriority, predicted: action.result.priority });
      groups.set(key, group);
    }
    return {
      groups: [...groups.values()].map(({ pairs, ...group }) => ({ ...group, ...evaluatePriorities(pairs) })),
      labeledActions: seen.size - excludedUnknownLabels, excludedUnknownLabels,
    };
  }
}

// Exact fingerprint within the same project and scanner, latest decision per kind.
// Free-form human notes, IDs and source revisions never enter provider prompts.
export function retrieveMemory(database: AppDatabase, scanId: string, findingId: string) {
  const scope = findingScope(database, scanId, findingId);
  const rows = database.db.select({ entry: memoryEntries, scanner: scannerRuns.scannerId })
    .from(memoryEntries).innerJoin(findings, eq(memoryEntries.findingId, findings.id))
    .innerJoin(scannerRuns, eq(findings.scannerRunId, scannerRuns.id))
    .innerJoin(scans, eq(scannerRuns.scanId, scans.id))
    .where(and(eq(memoryEntries.projectId, scope.scan.projectId), eq(scans.projectId, scope.scan.projectId),
      eq(findings.fingerprint, scope.finding.fingerprint), eq(scannerRuns.scannerId, scope.run.scannerId)))
    .orderBy(...latestOrder).all();
  const seen = new Set<Entry['kind']>();
  const selected: Entry[] = [];
  for (const { entry } of rows) {
    if (seen.has(entry.kind)) continue;
    seen.add(entry.kind);
    if (!entry.remembered || entry.revokedAt || entry.verdict === 'unreviewed') continue;
    selected.push(entry);
  }
  return {
    ids: selected.map(entry => entry.id),
    context: selected.map(entry => ({
      source: 'human-reviewed memory', kind: entry.kind,
      verdict: entry.verdict, expectedPriority: entry.expectedPriority, rating: entry.rating, testOutcome: entry.outcome,
      limitation: 'Historical human observation for a matching fingerprint; re-evaluate applicability. Test outcomes were reported by a human.',
    })),
  };
}
