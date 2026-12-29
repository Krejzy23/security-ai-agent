import { z } from 'zod';

export const aiProviderSchema = z.enum(['openai', 'ollama']);
export type AiProviderId = z.infer<typeof aiProviderSchema>;
export const aiToolSchema = z.enum(['scan_summary', 'related_findings']);
export type AiTool = z.infer<typeof aiToolSchema>;
export const aiAssessmentSchema = z.object({
  explanation: z.string().min(1).max(3000),
  priority: z.enum(['urgent', 'high', 'normal', 'low', 'unknown']),
  remediation: z.string().min(1).max(3000),
  limitations: z.string().min(1).max(1500),
  requestedTool: aiToolSchema.nullable(),
}).strict();
export type AiAssessment = z.infer<typeof aiAssessmentSchema>;
export const aiDraftSchema = z.object({ scanId: z.uuid(), findingId: z.uuid(), provider: aiProviderSchema, useMemory: z.boolean().default(false) }).strict();
export const aiApprovalSchema = z.object({ approved: z.literal(true), cloudConsent: z.boolean().default(false), paidConsent: z.boolean().default(false) }).strict();
export const aiToolApprovalSchema = z.object({ approved: z.literal(true), tool: aiToolSchema }).strict();
export const pairRequestSchema = z.object({ labelId: z.uuid() }).strict();
export const experimentSchema = z.object({
  pairId: z.uuid(), labelId: z.uuid(), side: z.enum(['baseline','memory']), cutoff: z.string(), signature: z.string(),
});
export type AiExperiment = z.infer<typeof experimentSchema>;
export const aiActionSchema = z.object({
  id: z.string(), scanId: z.string(), findingId: z.string(), provider: aiProviderSchema,
  model: z.string(), status: z.enum(['pending', 'running', 'completed', 'failed', 'rejected']),
  parentId: z.string().nullable(), tool: aiToolSchema.nullable(),
  context: z.string(), result: aiAssessmentSchema.nullable(), safeError: z.string().nullable(),
  estimatedInputTokens: z.number(), maxOutputTokens: z.number(), reservedCostMicros: z.number(),
  inputTokens: z.number().nullable(), outputTokens: z.number().nullable(), estimatedCostMicros: z.number().nullable(),
  createdAt: z.string(), approvedAt: z.string().nullable(), finishedAt: z.string().nullable(),
  experiment: experimentSchema.nullish(),
  memoryEntryIds: z.array(z.string()).default([]),
});
export type AiAction = z.infer<typeof aiActionSchema>;
export const aiSettingsSchema = z.object({
  providers: z.array(z.object({ id: aiProviderSchema, available: z.boolean(), model: z.string().nullable(), external: z.boolean(), reason: z.string().nullable().optional() })),
  perScanTokens: z.number(), dailyTokens: z.number(), dailyCostMicros: z.number(), maxOutputTokens: z.number(),
});
const aiUsageRow = z.object({
  provider: aiProviderSchema, model: z.string(), actualInput: z.number(), actualOutput: z.number(),
  chargedTokens: z.number(), costMicros: z.number(), unknownCalls: z.number(),
});
export const aiUsageSchema = z.object({ scan: z.array(aiUsageRow), today: z.array(aiUsageRow) });
