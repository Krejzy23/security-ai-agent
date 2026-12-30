import { createHash, randomUUID } from 'node:crypto';
import { and, desc, eq, gte, isNull, isNotNull, sql } from 'drizzle-orm';
import type { AiProviderId, AiTool } from '@appsec/shared';
import { aiAssessmentSchema } from '@appsec/shared';
import type { AppDatabase } from '../../db/client.js';
import { aiActions, pdfUsage, scans, deletedScanAiUsage } from '../../db/schema/index.js';
import type { Config } from '../../config/index.js';
import { InputError } from '../projects/source.js';
import { executeApprovedTool, findingContext, safeAssessment } from './context.js';
import { createProvider, costMicros, estimatedInputTokens, getProviderSettings, ProviderError, ollamaAvailability } from './providers.js';
import type { AiProvider, ProviderSettings, SummaryFormat } from './providers.js';
import { replaySource, retrieveMemory } from '../memory/service.js';

type Action = typeof aiActions.$inferSelect;
const MAX_ACTIONS_PER_SCAN = 30;

export class AiService {
  private active = new Map<string, { controller: AbortController; work: Promise<void> }>();
  private stopped = false;
  constructor(private database: AppDatabase, private config: Config, private provider: AiProvider = createProvider(config)) {}

  async settings() {
    const providers = await Promise.all((['openai', 'ollama'] as const).map(async id => {
      const settings = getProviderSettings(this.config, id);
      const reason = !settings ? 'Provider disabled or not fully configured' : id === 'ollama' ? await ollamaAvailability(settings) : null;
      return { id, available: reason === null, model: settings?.model ?? null, external: id === 'openai', reason };
    }));
    const { scanTokens, dailyTokens, dailyCostMicros, maxOutputTokens } = this.config.ai;
    return { providers, perScanTokens: scanTokens, dailyTokens, dailyCostMicros, maxOutputTokens };
  }
  recover() {
    this.database.db.update(pdfUsage).set({ finishedAt: new Date().toISOString() }).where(isNull(pdfUsage.finishedAt)).run();
    this.database.db.update(aiActions).set({ status: 'failed', safeError: 'Server restarted during AI request; usage is unknown', finishedAt: new Date().toISOString() }).where(eq(aiActions.status, 'running')).run();
  }
  private credentials() { return [this.config.ai.openaiKey, this.config.githubToken]; }
  private requireProvider(id: AiProviderId) {
    if (this.stopped) throw new InputError('AI_BUSY', 'AI engine is shutting down', 503);
    const settings = getProviderSettings(this.config, id);
    if (!settings) throw new InputError('AI_DISABLED', 'AI provider is disabled or not fully configured', 409);
    return settings;
  }
  private requireScan(scanId: string) {
    if (!this.database.db.select({ id: scans.id }).from(scans).where(eq(scans.id, scanId)).get()) throw new InputError('NOT_FOUND', 'Scan not found', 404);
  }
  get(id: string) {
    const row = this.database.db.select().from(aiActions).where(eq(aiActions.id, id)).get();
    if (!row) throw new InputError('NOT_FOUND', 'AI action not found', 404);
    return row;
  }
  list(scanId: string) {
    this.requireScan(scanId);
    return this.database.db.select().from(aiActions).where(eq(aiActions.scanId, scanId)).orderBy(desc(aiActions.createdAt)).limit(MAX_ACTIONS_PER_SCAN).all();
  }
  private usageFor(scanId?: string, daily = false) {
    const startOfDay = new Date();
    startOfDay.setUTCHours(0, 0, 0, 0);
    const filter = and(isNotNull(aiActions.approvedAt), scanId ? eq(aiActions.scanId, scanId) : undefined, daily ? gte(aiActions.approvedAt, startOfDay.toISOString()) : undefined);
    const rows = this.database.db.select({
      provider: aiActions.provider, model: aiActions.model,
      actualInput: sql<number>`coalesce(sum(${aiActions.inputTokens}), 0)`,
      actualOutput: sql<number>`coalesce(sum(${aiActions.outputTokens}), 0)`,
      chargedTokens: sql<number>`coalesce(sum(coalesce(${aiActions.inputTokens}, ${aiActions.estimatedInputTokens}) + coalesce(${aiActions.outputTokens}, ${aiActions.maxOutputTokens})), 0)`,
      costMicros: sql<number>`coalesce(sum(coalesce(${aiActions.estimatedCostMicros}, ${aiActions.reservedCostMicros})), 0)`,
      unknownCalls: sql<number>`coalesce(sum(case when ${aiActions.inputTokens} is null or ${aiActions.outputTokens} is null then 1 else 0 end), 0)`,
    }).from(aiActions).where(filter).groupBy(aiActions.provider, aiActions.model).all();
    const summaries = this.database.db.select({
      provider: sql<'ollama'>`'ollama'`, model: pdfUsage.model,
      actualInput: sql<number>`coalesce(sum(${pdfUsage.inputTokens}), 0)`,
      actualOutput: sql<number>`coalesce(sum(${pdfUsage.outputTokens}), 0)`,
      chargedTokens: sql<number>`sum(coalesce(${pdfUsage.inputTokens}, ${pdfUsage.estimatedInputTokens}) + coalesce(${pdfUsage.outputTokens}, ${pdfUsage.maxOutputTokens}))`,
      costMicros: sql<number>`0`,
      unknownCalls: sql<number>`sum(case when ${pdfUsage.inputTokens} is null then 1 else 0 end)`,
    }).from(pdfUsage).where(and(scanId ? eq(pdfUsage.scanId, scanId) : undefined,
      daily ? gte(pdfUsage.approvedAt, startOfDay.toISOString()) : undefined)).groupBy(pdfUsage.model).all();
    const archived = daily && !scanId ? this.database.db.select().from(deletedScanAiUsage)
      .where(eq(deletedScanAiUsage.day, startOfDay.toISOString().slice(0, 10))).all() : [];
    const combined: typeof rows = [...archived, ...summaries];
    for (const usage of combined) {
      const existing = rows.find(row => row.provider === usage.provider && row.model === usage.model);
      if (!existing) {
        const { provider, model, actualInput, actualOutput, chargedTokens, costMicros, unknownCalls } = usage;
        rows.push({ provider, model, actualInput, actualOutput, chargedTokens, costMicros, unknownCalls });
        continue;
      }
      existing.actualInput += usage.actualInput;
      existing.actualOutput += usage.actualOutput;
      existing.chargedTokens += usage.chargedTokens;
      existing.costMicros += usage.costMicros;
      existing.unknownCalls += usage.unknownCalls;
    }
    return rows;
  }
  usage(scanId: string) {
    this.requireScan(scanId);
    return { scan: this.usageFor(scanId), today: this.usageFor(undefined, true) };
  }
  private ensureCapacity(scanId: string) {
    const count = this.database.db.select({ count: sql<number>`count(*)` }).from(aiActions).where(eq(aiActions.scanId, scanId)).get()?.count ?? 0;
    if (count >= MAX_ACTIONS_PER_SCAN) throw new InputError('AI_LIMIT', 'AI action limit for this scan reached', 409);
  }
  private draftAction(scanId: string, findingId: string, settings: ProviderSettings, context: string, parentId: string | null = null, tool: AiTool | null = null, memoryEntryIds: string[] = [], experiment: Action["experiment"]=null) {
    this.ensureCapacity(scanId);
    const estimate = estimatedInputTokens(context);
    const maxOutputTokens = this.config.ai.maxOutputTokens;
    if (context.length > 8000 || estimate + maxOutputTokens > this.config.ai.scanTokens || estimate + maxOutputTokens > 8192) {
      throw new InputError('AI_LIMIT', 'AI context exceeds configured request limits', 409);
    }
    const id = randomUUID();
    this.database.db.insert(aiActions).values({
      id, scanId, findingId, parentId, tool, provider: settings.id, model: settings.model, status: 'pending', context, memoryEntryIds, experiment,
      estimatedInputTokens: estimate, maxOutputTokens, reservedCostMicros: costMicros(estimate, maxOutputTokens, settings),
      inputRate: String(settings.inputRate), outputRate: String(settings.outputRate), createdAt: new Date().toISOString(),
    }).run();
    return this.get(id);
  }
  draft(scanId: string, findingId: string, providerId: AiProviderId, useMemory = false) {
    const settings = this.requireProvider(providerId);
    const context = findingContext(this.database, scanId, findingId, this.credentials());
    const memory = useMemory ? retrieveMemory(this.database, scanId, findingId) : { ids: [], context: [] };
    return this.draftAction(scanId, findingId, settings, JSON.stringify({ finding: context, ...(useMemory ? { reviewedMemory: memory.context } : {}) }), null, null, memory.ids);
  }
  private pairInputs(labelId:string){
    const {scanId,findingId,memory,cutoff}=replaySource(this.database,labelId);
    const finding=findingContext(this.database,scanId,findingId,this.credentials());
    const baseline=JSON.stringify({finding});
    const reviewed=JSON.stringify({finding,reviewedMemory:memory.context});
    const signature=createHash('sha256').update(JSON.stringify([baseline,reviewed,memory.ids,this.config.ai.maxOutputTokens])).digest('hex');
    return {scanId,findingId,baseline,reviewed,ids:memory.ids,cutoff,signature};
  }
  preparePair(labelId:string):[Action,Action]{
    const settings=this.requireProvider('ollama');
    return this.database.db.transaction(()=>{
      const {scanId,findingId,baseline,reviewed,ids,cutoff,signature}=this.pairInputs(labelId);
      const existing=this.database.db.select({experiment:aiActions.experiment}).from(aiActions)
        .where(and(eq(aiActions.findingId,findingId),sql`ai_actions.status in ('pending','running')`)).all();
      if(existing.some(row=>row.experiment?.labelId===labelId)) throw new InputError('PAIR_PENDING','Finish or reject existing drafts first',409);
      const meta={pairId:randomUUID(),labelId,cutoff,signature};
      return [
        this.draftAction(scanId,findingId,settings,baseline,null,null,[],{...meta,side:'baseline'}),
        this.draftAction(scanId,findingId,settings,reviewed,null,null,ids,{...meta,side:'memory'}),
      ] satisfies [Action,Action];
    });
  }
  approveTool(parentId: string, tool: AiTool) {
    const parent = this.get(parentId);
    if (parent.experiment || parent.status !== 'completed' || parent.parentId || parent.result?.requestedTool !== tool) throw new InputError('AI_TOOL_DENIED', 'Tool was not proposed by this completed AI assessment', 409);
    if (this.database.db.select({ id: aiActions.id }).from(aiActions).where(eq(aiActions.parentId, parent.id)).get()) throw new InputError('AI_TOOL_DENIED', 'Tool was already approved for this assessment', 409);
    const settings = this.requireProvider(parent.provider);
    const finding = findingContext(this.database, parent.scanId, parent.findingId, this.credentials());
    this.ensureCapacity(parent.scanId);
    const result = executeApprovedTool(this.database, parent.scanId, parent.findingId, tool);
    // Tool execution is local and creates a separate pending provider request; it never sends data.
    const memory = parent.memoryEntryIds.length ? retrieveMemory(this.database, parent.scanId, parent.findingId) : { ids: [], context: [] };
    return this.draftAction(parent.scanId, parent.findingId, settings, JSON.stringify({ finding, toolContext: result, ...(memory.ids.length ? { reviewedMemory: memory.context } : {}) }), parent.id, tool, memory.ids);
  }
  reject(id: string) {
    const updated = this.database.db.update(aiActions).set({ status: 'rejected', finishedAt: new Date().toISOString() })
      .where(and(eq(aiActions.id, id), eq(aiActions.status, 'pending'))).run();
    if (!updated.changes) throw new InputError('AI_ACTION_STATE', 'AI action is not pending', 409);
    return this.get(id);
  }
  private checkBudget(scanId: string, requestTokens: number, reservedCost: number) {
      const scanTokens = this.usageFor(scanId).reduce((sum, item) => sum + item.chargedTokens, 0);
      const today = this.usageFor(undefined, true);
      const dailyTokens = today.reduce((sum, item) => sum + item.chargedTokens, 0);
      const dailyCost = today.reduce((sum, item) => sum + item.costMicros, 0);
      if (scanTokens + requestTokens > this.config.ai.scanTokens || dailyTokens + requestTokens > this.config.ai.dailyTokens ||
        dailyCost + reservedCost > this.config.ai.dailyCostMicros) throw new InputError('AI_BUDGET', 'AI token or estimated cost budget would be exceeded', 409);
  }
  async pdfSummary(scanId: string, context: string, format: SummaryFormat, signal: AbortSignal) {
    const settings = this.requireProvider('ollama');
    this.requireScan(scanId);
    if (this.active.size) throw new InputError('AI_BUSY', 'Another AI request is running', 409);
    signal.throwIfAborted();
    const id = randomUUID();
    const estimate = estimatedInputTokens(context, format);
    const limit = Math.min(384, this.config.ai.maxOutputTokens);
    if (estimate + limit > 8192) throw new InputError('AI_LIMIT', 'Report exceeds local context limit', 409);
    this.database.db.transaction(tx => {
      this.checkBudget(scanId, estimate + limit, 0);
      tx.insert(pdfUsage).values({
        id, scanId, model: settings.model, approvedAt: new Date().toISOString(),
        estimatedInputTokens: estimate, maxOutputTokens: limit,
      }).run();
    });
    const controller = new AbortController();
    const combined = AbortSignal.any([signal, controller.signal, AbortSignal.timeout(120000)]);
    const work = Promise.resolve().then(() => this.provider.generate(settings, context, limit, combined, format))
      .then(result => {
        this.database.db.update(pdfUsage).set({ inputTokens: result.inputTokens, outputTokens: result.outputTokens })
          .where(eq(pdfUsage.id, id)).run();
        return result.text;
      }).catch(() => { throw new InputError('AI_UNAVAILABLE', 'Local Ollama request failed. Check the local model or export without a summary.', 502); })
      .finally(() => {
        this.active.delete(id);
        this.database.db.update(pdfUsage).set({ finishedAt: new Date().toISOString() }).where(eq(pdfUsage.id, id)).run();
      });
    this.active.set(id, { controller, work: work.then(() => undefined, () => undefined) });
    return work;
  }
  approve(id: string, cloudConsent: boolean, paidConsent: boolean) {
    const action = this.get(id);
    const settings = this.requireProvider(action.provider);
    if (action.status !== 'pending') throw new InputError('AI_ACTION_STATE', 'AI action is not pending', 409);
    if (action.provider === 'openai' && (!cloudConsent || !paidConsent)) throw new InputError('AI_CONSENT', 'Cloud transfer and paid usage require explicit approval', 403);
    if (settings.model !== action.model || String(settings.inputRate) !== action.inputRate || String(settings.outputRate) !== action.outputRate ||
      action.maxOutputTokens !== this.config.ai.maxOutputTokens || action.estimatedInputTokens !== estimatedInputTokens(action.context)) throw new InputError('AI_CONFIG_CHANGED', 'AI configuration or instructions changed; create a new draft', 409);
    if(action.experiment){
      const inputs=this.pairInputs(action.experiment.labelId);
      if(action.provider!=='ollama'||action.experiment.signature!==inputs.signature ||
        action.context!==(action.experiment.side==='baseline'?inputs.baseline:inputs.reviewed))
        throw new InputError('STALE_PAIR','Historical memory or scan data changed. Reject remaining drafts.',409);
    } else if (action.memoryEntryIds.length > 0) {
      const current = retrieveMemory(this.database, action.scanId, action.findingId);
      if (JSON.stringify(current.ids) !== JSON.stringify(action.memoryEntryIds)) throw new InputError('AI_MEMORY_CHANGED', 'Reviewed memory changed after draft creation; prepare a new draft', 409);
    }
    if (this.active.size > 0) throw new InputError('AI_BUSY', 'Another AI request is running', 409);
    this.database.db.transaction(tx => {
      this.checkBudget(action.scanId, action.estimatedInputTokens + action.maxOutputTokens, action.reservedCostMicros);
      const updated = tx.update(aiActions).set({ status: 'running', approvedAt: new Date().toISOString() })
        .where(and(eq(aiActions.id, id), eq(aiActions.status, 'pending'))).run();
      if (!updated.changes) throw new InputError('AI_ACTION_STATE', 'AI action is not pending', 409);
    });
    const controller = new AbortController();
    const work = this.run(action, settings, controller.signal).finally(() => this.active.delete(id));
    this.active.set(id, { controller, work: work.then(() => undefined) });
    return this.get(id);
  }
  private async run(action: Action, settings: ProviderSettings, signal: AbortSignal) {
    try {
      const usage = await this.provider.generate(settings, action.context, action.maxOutputTokens, AbortSignal.any([signal, AbortSignal.timeout(120000)]));
      if (!Number.isSafeInteger(usage.inputTokens) || !Number.isSafeInteger(usage.outputTokens) || usage.inputTokens < 0 || usage.outputTokens < 0 || usage.inputTokens > 10000000 || usage.outputTokens > 10000000) throw new ProviderError('AI provider response invalid');
      this.database.db.update(aiActions).set({
        inputTokens: usage.inputTokens, outputTokens: usage.outputTokens, estimatedCostMicros: costMicros(usage.inputTokens, usage.outputTokens, settings),
      }).where(eq(aiActions.id, action.id)).run();
      if (!usage.text || usage.text.length > 12000) throw new ProviderError('AI provider response invalid');
      const result = safeAssessment(aiAssessmentSchema.parse(JSON.parse(usage.text)), this.credentials());
      if (action.parentId || action.experiment) result.requestedTool = null;
      this.database.db.update(aiActions).set({ status: 'completed', result, finishedAt: new Date().toISOString() }).where(eq(aiActions.id, action.id)).run();
    } catch (error) {
      const safeError = error instanceof ProviderError ? error.message : 'AI assessment failed or returned invalid output';
      this.database.db.update(aiActions).set({ status: 'failed', safeError, finishedAt: new Date().toISOString() }).where(eq(aiActions.id, action.id)).run();
    }
  }
  async shutdown() {
    this.stopped = true;
    for (const { controller } of this.active.values()) controller.abort();
    await Promise.all([...this.active.values()].map(item => item.work));
  }
}
