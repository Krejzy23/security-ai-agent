import { randomUUID } from 'node:crypto';
import { and, desc, eq, sql } from 'drizzle-orm';
import type { z } from 'zod';
import type { Evaluation } from '@appsec/shared';
import type { findingReviewSchema, aiFeedbackSchema, projectNoteSchema, testObservationSchema } from '@appsec/shared';
import type { AppDatabase } from '../../db/client.js';
import { memoryEntries, findings, scans, scannerRuns, aiActions, projects } from '../../db/schema/index.js';
import type { Config } from '../../config/index.js';
import { InputError } from '../projects/source.js';
import { redactText } from '../ai/context.js';
import { ReportService } from '../reports/service.js';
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
  feedbackDetail(actionId:string) {
    const action = this.database.db.select().from(aiActions).where(eq(aiActions.id,actionId)).get();
    if (!action || action.experiment || action.status !== 'completed' || !action.finishedAt)
      throw new InputError('REVIEW_STATE','A completed regular assessment is required',409);
    const {scan,run} = findingScope(this.database,action.scanId,action.findingId);
    const latest = this.database.db.select({id:memoryEntries.id}).from(memoryEntries)
      .where(eq(memoryEntries.actionId,action.id)).orderBy(...latestOrder).get();
    const reports = new ReportService(this.database,this.config);
    const options = this.database.db.select().from(scans).where(and(eq(scans.projectId,scan.projectId),
      eq(scans.retestOf,scan.id))).orderBy(desc(scans.createdAt)).all()
      .filter(row=>row.createdAt > action.finishedAt! && row.sourceBranch===scan.sourceBranch && row.mode==='static' && row.finishedAt && ['completed','failed','cancelled'].includes(row.status))
      .map(row=>{
        const comparison = reports.build(row.id,scan.id).comparison;
        let observation: NonNullable<Entry['observation']> = 'inconclusive';
        if(comparison?.sameBranch && comparison.comparableScanners.includes(run.scannerId)){
          if(comparison.unchangedFindings.some(f=>f.previousFindingId===action.findingId)) observation='observed';
          if(comparison.notObservedFindings.some(f=>f.findingId===action.findingId)) observation='not_observed';
        }
        return {id:row.id,createdAt:row.createdAt,observation};
      });
    return { latest:latest ? this.get(latest.id):null, options };
  }
  feedback(input: z.infer<typeof aiFeedbackSchema>) {
    const action = this.database.db.select().from(aiActions).where(eq(aiActions.id, input.actionId)).get();
    if (!action || action.experiment || action.status !== 'completed' || !action.result) throw new InputError('REVIEW_STATE', 'Only completed AI assessments can be reviewed', 409);
    const scope = findingScope(this.database, action.scanId, action.findingId);
    const retest = input.retestScanId ? this.feedbackDetail(action.id).options.find(row=>row.id===input.retestScanId) : null;
    if(input.retestScanId && (!input.applied || !retest)) throw new InputError('INVALID_RETEST','Select a later retest of this scan and confirm application',409);
    return this.insert({
      explanationRating:input.explanationRating, remediationRating:input.remediationRating, applied:input.applied,
      retestScanId:retest?.id, observation:retest?.observation,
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
    const rows = this.database.db.select({ entry:memoryEntries,action:{id:aiActions.id,model:aiActions.model,provider:aiActions.provider,
      experiment:aiActions.experiment,result:aiActions.result,memoryEntryIds:aiActions.memoryEntryIds} })
      .from(memoryEntries).innerJoin(aiActions, eq(memoryEntries.actionId, aiActions.id))
      .where(and(eq(memoryEntries.projectId, projectId), eq(memoryEntries.kind, 'ai_feedback'), eq(aiActions.status, 'completed')))
      .orderBy(...latestOrder).all();
    const seen = new Set<string>();
    const counts = () => ({helpful:0,partial:0,incorrect:0});
    const quality = { explanation:counts(),remediation:counts(),applied:0,observed:0,not_observed:0,inconclusive:0 };
    let excludedUnknownLabels = 0;
    const groups = new Map<string, { provider: string; model: string; memory: boolean; pairs: LabeledPrediction[] }>();
    for (const { entry, action } of rows) {
      if (seen.has(action.id)) continue;
      if(action.experiment) continue;
      seen.add(action.id);
      if(entry.explanationRating) quality.explanation[entry.explanationRating]++;
      if(entry.remediationRating) quality.remediation[entry.remediationRating]++;
      if(entry.applied) quality.applied++;
      if(entry.retestScanId && entry.observation) quality[entry.observation]++;
      if (!entry.expectedPriority || entry.expectedPriority === 'unknown' || !action.result) { excludedUnknownLabels++; continue; }
      const memory = action.memoryEntryIds.length > 0;
      const key = JSON.stringify([action.provider, action.model, memory]);
      const group = groups.get(key) ?? { provider: action.provider, model: action.model, memory, pairs: [] };
      group.pairs.push({ expected: entry.expectedPriority, predicted: action.result.priority });
      groups.set(key, group);
    }
    return {
      ...quality, ...evaluatePairs(this.database,projectId),
      groups: [...groups.values()].map(({ pairs, ...group }) => ({ ...group, ...evaluatePriorities(pairs) })),
      labeledActions: seen.size - excludedUnknownLabels, excludedUnknownLabels,
    };
  }
}

// Exact fingerprint within the same project and scanner, latest decision per kind.
// Free-form human notes, IDs and source revisions never enter provider prompts.
export function retrieveMemory(database: AppDatabase, scanId: string, findingId: string, historical = false) {
  const scope = findingScope(database, scanId, findingId);
  const rows = database.db.select({ entry: memoryEntries, branch:scans.sourceBranch, scanned:scans.createdAt, scanner: scannerRuns.scannerId })
    .from(memoryEntries).innerJoin(findings, eq(memoryEntries.findingId, findings.id))
    .innerJoin(scannerRuns, eq(findings.scannerRunId, scannerRuns.id))
    .innerJoin(scans, eq(scannerRuns.scanId, scans.id))
    .where(and(eq(memoryEntries.projectId, scope.scan.projectId), eq(scans.projectId, scope.scan.projectId),
      eq(findings.fingerprint, scope.finding.fingerprint), eq(scannerRuns.scannerId, scope.run.scannerId)))
    .orderBy(...latestOrder).all();
  const selected=approvedEntries(rows.filter(row=>!historical ||
    (row.branch===scope.scan.sourceBranch && row.scanned<scope.scan.createdAt && row.entry.createdAt<scope.scan.createdAt))
    .map(row=>row.entry));
  return {
    ids: selected.map(entry => entry.id),
    context: selected.map(entry => ({
      source: 'human-reviewed memory', kind: entry.kind,
      ...(entry.explanationRating ? {explanationRating:entry.explanationRating}:{}),
      ...(entry.remediationRating ? {remediationRating:entry.remediationRating}:{}),
      verdict: entry.verdict, expectedPriority: entry.expectedPriority, rating: entry.rating, testOutcome: entry.outcome,
      limitation: 'Historical human observation for a matching fingerprint; re-evaluate applicability. Test outcomes were reported by a human.',
    })),
  };
}

function labels(database:AppDatabase, projectId:string){
  const rows=database.db.select({entry:memoryEntries,title:findings.title,cutoff:scans.createdAt,
    branch:scans.sourceBranch,scanner:scannerRuns.scannerId,fingerprint:findings.fingerprint})
    .from(memoryEntries).innerJoin(findings,eq(findings.id,memoryEntries.findingId))
    .innerJoin(scannerRuns,eq(scannerRuns.id,findings.scannerRunId))
    .innerJoin(scans,eq(scans.id,memoryEntries.scanId))
    .where(and(eq(scans.projectId,projectId),eq(memoryEntries.projectId,projectId),
      sql`memory_entries.kind in ('finding_review','ai_feedback')`))
    .orderBy(...latestOrder).all();
  const seen=new Set<string>();
  return rows.flatMap(({entry,title,cutoff,branch,scanner,fingerprint})=>{
    if(!entry.findingId || !entry.scanId || seen.has(entry.findingId)) return [];
    seen.add(entry.findingId);
    if(!entry.expectedPriority || entry.expectedPriority==='unknown' ||
      (entry.kind==='finding_review' && entry.verdict!=='confirmed')) return [];
    return [{labelId:entry.id,scanId:entry.scanId,findingId:entry.findingId,title,cutoff,branch,scanner,fingerprint,expected:entry.expectedPriority}];
  });
}

export function replaySource(database:AppDatabase,labelId:string){
  const label=database.db.select().from(memoryEntries).where(eq(memoryEntries.id,labelId)).get();
  const item=label && labels(database,label.projectId).find(row=>row.labelId===labelId);
  if(!item) throw new InputError('STALE_LABEL','Review label missing or superseded',409);
  const memory=retrieveMemory(database,item.scanId,item.findingId,true);
  if(!memory.ids.length) throw new InputError('NO_HISTORY','No approved matching memory before this scan',409);
  return {...item,memory};
}

function evaluatePairs(database:AppDatabase,projectId:string){
  const actions=database.db.select({experiment:aiActions.experiment,status:aiActions.status,
    result:aiActions.result,model:aiActions.model}).from(aiActions).innerJoin(scans,eq(scans.id,aiActions.scanId))
    .where(and(eq(scans.projectId,projectId),sql`ai_actions.experiment is not null`)).orderBy(desc(aiActions.createdAt)).all();
  const pairs=new Map<string,typeof actions>();
  for(const action of actions){
    if(!action.experiment) continue;
    const id=action.experiment.pairId;
    pairs.set(id,[...(pairs.get(id)??[]),action]);
  }
  // One project query for all eligibility checks. Approval re-reads the exact source records.
  const history=database.db.select({fingerprint:findings.fingerprint,scanner:scannerRuns.scannerId,
    branch:scans.sourceBranch,scanned:scans.createdAt,entry:memoryEntries})
    .from(memoryEntries).innerJoin(findings,eq(findings.id,memoryEntries.findingId))
    .innerJoin(scannerRuns,eq(scannerRuns.id,findings.scannerRunId)).innerJoin(scans,eq(scans.id,scannerRuns.scanId))
    .where(and(eq(scans.projectId,projectId),eq(memoryEntries.projectId,projectId))).orderBy(...latestOrder).all();
  const byFingerprint=new Map<string,typeof history>();
  for(const entry of history){
    const group=byFingerprint.get(entry.fingerprint)??[];
    group.push(entry);
    byFingerprint.set(entry.fingerprint,group);
  }
  const cases:Evaluation['cases']=labels(database,projectId).map(item=>{
    const candidates=(byFingerprint.get(item.fingerprint)??[]).filter(row=>row.scanner===item.scanner && row.fingerprint===item.fingerprint &&
      row.branch===item.branch && row.scanned<item.cutoff && row.entry.createdAt<item.cutoff);
    const eligible=approvedEntries(candidates.map(row=>row.entry)).length>0;
    const results:Evaluation['cases'][number]['results']=[];
    let pending=false;
    for(const pair of pairs.values()){
      const a=pair.find(row=>row.experiment?.side==='baseline');
      const b=pair.find(row=>row.experiment?.side==='memory');
      if(!a || !b || a.experiment?.labelId!==item.labelId || b.experiment?.labelId!==item.labelId ||
         a.model!==b.model || a.experiment.signature!==b.experiment.signature) continue;
      if(pair.some(row=>row.status==='pending'||row.status==='running')) pending=true;
      if(a.status==='completed' && b.status==='completed' && a.result && b.result && !results.some(r=>r.model===a.model))
        results.push({model:a.model,baseline:a.result.priority,memory:b.result.priority});
    }
    const {labelId,scanId,findingId,title,expected}=item;
    return {labelId,scanId,findingId,title,expected,eligible,pending,results};
  });
  const models=new Set(cases.flatMap(item=>item.results.map(r=>r.model)));
  const comparisons=[...models].map(model=>{
    const rows=cases.flatMap(item=>item.results.filter(r=>r.model===model).map(r=>({...r,expected:item.expected})));
    const improved=rows.filter(r=>r.baseline!==r.expected && r.memory===r.expected).length;
    const degraded=rows.filter(r=>r.baseline===r.expected && r.memory!==r.expected).length;
    return {model,improved,degraded,tied:rows.length-improved-degraded,
      baseline:evaluatePriorities(rows.map(r=>({expected:r.expected,predicted:r.baseline}))),
      memory:evaluatePriorities(rows.map(r=>({expected:r.expected,predicted:r.memory})))};
  });
  return {cases,comparisons};
}

function approvedEntries(entries:Entry[]){
  const seen = new Set<Entry['kind']>();
  const selected: Entry[] = [];
  for (const entry of entries) {
    if (seen.has(entry.kind)) continue;
    seen.add(entry.kind);
    if (!entry.remembered || entry.revokedAt || entry.verdict === 'unreviewed') continue;
    selected.push(entry);
  }
  return selected;
}
