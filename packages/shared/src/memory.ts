import { z } from 'zod';

export const reviewStatusSchema = z.enum(['unreviewed', 'confirmed', 'false_positive']);
export const prioritySchema = z.enum(['urgent', 'high', 'normal', 'low', 'unknown']);
export const feedbackRatingSchema = z.enum(['helpful', 'partial', 'incorrect']);
export const testOutcomeSchema = z.enum(['passed', 'failed', 'inconclusive']);
export const noteSchema = z.string().trim().max(1500).default('');
const approval = { note: noteSchema, remember: z.boolean().default(false), acknowledged: z.literal(true) };

export const findingReviewSchema = z.object({
  scanId: z.uuid(), findingId: z.uuid(), verdict: reviewStatusSchema,
  expectedPriority: prioritySchema.nullable().default(null), ...approval,
}).strict();
const dimensions = {
  explanationRating: feedbackRatingSchema.nullable(), remediationRating: feedbackRatingSchema.nullable(),
  applied: z.boolean().nullable(), retestScanId: z.uuid().nullable(),
};
export const observationSchema = z.enum(['observed','not_observed','inconclusive']);
export const aiFeedbackSchema = z.object({
  actionId: z.uuid(), rating: feedbackRatingSchema,
  ...z.object(dimensions).partial().shape,
  expectedPriority: prioritySchema.nullable().default(null), ...approval,
 }).strict().refine(value => !value.retestScanId || value.applied === true);
export const projectNoteSchema = z.object({ projectId: z.uuid(), ...approval, remember: z.literal(false).default(false), note: z.string().trim().min(1).max(1500) }).strict();
export const testObservationSchema = z.object({
  scanId: z.uuid(), findingId: z.uuid(), outcome: testOutcomeSchema, ...approval,
}).strict();
export const memoryEntrySchema = z.object({
  id: z.string(), projectId: z.string(), scanId: z.string().nullable(), findingId: z.string().nullable(), actionId: z.string().nullable(),
  kind: z.enum(['finding_review', 'ai_feedback', 'project_note', 'test_observation']),
  verdict: reviewStatusSchema.nullable(), expectedPriority: prioritySchema.nullable(), rating: feedbackRatingSchema.nullable(),
  ...dimensions, observation: observationSchema.nullable(),
  outcome: testOutcomeSchema.nullable(), note: z.string(), remembered: z.boolean(), createdAt: z.string(), revokedAt: z.string().nullable(),
  sourceRevision: z.string().nullable(), scannerId: z.string().nullable(),
});
export type MemoryEntry = z.infer<typeof memoryEntrySchema>;
export const priorityMetricsSchema = z.object({
  underestimated:z.number(), labeled: z.number(), correct: z.number(), abstained: z.number(),
  accuracy: z.number().nullable(), coverage: z.number().nullable(),
  highPriorityPrecision: z.number().nullable(), highPriorityRecall: z.number().nullable(),
  truePositive: z.number(), falsePositive: z.number(), falseNegative: z.number(), trueNegative: z.number(),
});
export const feedbackDetailSchema = z.object({
  latest: memoryEntrySchema.nullable(),
  options: z.array(z.object({id:z.uuid(), createdAt:z.string(), observation:observationSchema})),
});
const ratingCounts = z.object({helpful:z.number(), partial:z.number(), incorrect:z.number()});
export const evaluationSchema = z.object({
  groups: z.array(priorityMetricsSchema.extend({ provider: z.string(), model: z.string(), memory: z.boolean() })),
  explanation: ratingCounts, remediation: ratingCounts,
  applied:z.number(), observed:z.number(), not_observed:z.number(), inconclusive:z.number(),
  cases:z.array(z.object({labelId:z.uuid(), scanId:z.uuid(), findingId:z.uuid(), title:z.string(), expected:prioritySchema,
    eligible:z.boolean(), pending:z.boolean(), results:z.array(z.object({model:z.string(), baseline:prioritySchema, memory:prioritySchema}))})),
  comparisons:z.array(z.object({model:z.string(), baseline:priorityMetricsSchema, memory:priorityMetricsSchema,
    improved:z.number(), degraded:z.number(), tied:z.number()})),
  labeledActions: z.number(), excludedUnknownLabels: z.number(),
});
export type Evaluation = z.infer<typeof evaluationSchema>;
