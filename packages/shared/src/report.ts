import { z } from 'zod';
import { scanGateSchema } from './security-policy.js';

const counts = z.object({
  total: z.number(),
  severity: z.record(z.string(), z.number()),
  review: z.record(z.string(), z.number()),
  category: z.record(z.string(), z.number()),
});
const comparison = z.object({
  previousScanId: z.string(), previousCreatedAt: z.string(),
  comparableScanners: z.array(z.string()), excludedScanners: z.array(z.string()),
  newCount: z.number(), unchangedCount: z.number(), notObservedCount: z.number(),
  newFindings: z.array(z.object({ findingId: z.string(), scannerId: z.string(), fingerprint: z.string(), title: z.string() })),
  notObservedFindings: z.array(z.object({ findingId: z.string(), scannerId: z.string(), fingerprint: z.string(), title: z.string() })),
});
export const reportSummarySchema = z.object({
  scanId: z.string(), projectName: z.string(), status: z.string(), counts,
  comparison: comparison.nullable(), complete: z.boolean(),
  sourceType: z.enum(['local', 'github']), mode: z.string().default('static'), branch: z.string().nullable(), revision: z.string().nullable(),
  createdAt: z.string(), startedAt: z.string().nullable(), finishedAt: z.string().nullable(),
  sourceError: z.string().nullable(),
  scannerRuns: z.array(z.object({
    id: z.string(), scannerId: z.string(), version: z.string().nullable(), status: z.string(), findingCount: z.number().nullable(),
    startedAt: z.string().nullable(), finishedAt: z.string().nullable(), safeError: z.string().nullable(),
    summary: z.record(z.string(), z.number()).nullable(),
  })),
  aiAssessments: z.array(z.object({
    id: z.string(), findingId: z.string(), provider: z.string(), model: z.string(), status: z.string(),
    inputTokens: z.number().nullable(), outputTokens: z.number().nullable(), estimatedCostMicros: z.number().nullable(),
    suggestedPriority: z.string().nullable(),
  })),
  securityGate: scanGateSchema.optional(),
  limitations: z.array(z.string()),
});
export type ReportSummary = z.infer<typeof reportSummarySchema>;
