import { z } from 'zod';
import { scanGateSchema } from './security-policy.js';

const counts = z.object({
  total: z.number(),
  severity: z.record(z.string(), z.number()),
  review: z.record(z.string(), z.number()),
  category: z.record(z.string(), z.number()),
});
const comparisonFinding = z.object({
  findingId: z.string(), scannerId: z.string(), fingerprint: z.string(), title: z.string(),
  severity: z.string(), ruleId: z.string(), packageName: z.string().nullable(), packageVersion: z.string().nullable(),
  relativePath: z.string().nullable(), line: z.number().nullable(), identifiers: z.array(z.string()),
});
const comparison = z.object({
  previousRevision: z.string().nullable(),
  currentRevision: z.string().nullable(),
  returningIds: z.array(z.string()),
  inconclusiveFindings: z.array(comparisonFinding.omit({ fingerprint: true })),
  coverage: z.array(z.object({
    scannerId: z.string(), before: z.string().nullable(), after: z.string().nullable(), reason: z.string().nullable(),
  })),
  previousScanId: z.string(), previousCreatedAt: z.string(), previousBranch: z.string().nullable(), currentBranch: z.string().nullable(), sameBranch: z.boolean(),
  comparableScanners: z.array(z.string()), excludedScanners: z.array(z.string()),
  newCount: z.number(), unchangedCount: z.number(), notObservedCount: z.number(),
  newFindings: z.array(comparisonFinding),
  unchangedFindings: z.array(comparisonFinding.extend({ previousFindingId: z.string(), previousPackageVersion: z.string().nullable(), matchType: z.enum(['fingerprint', 'dependency']) })),
  notObservedFindings: z.array(comparisonFinding),
});
export const comparisonScanOptionsSchema = z.array(z.object({
  id: z.uuid(), createdAt: z.string(), status: z.enum(['completed', 'failed', 'cancelled']),
  branch: z.string().nullable(), revision: z.string().nullable(),
}));
export type ComparisonScanOption = z.infer<typeof comparisonScanOptionsSchema>[number];
export const reportSummarySchema = z.object({
  retestOf: z.uuid().nullish(),
  scanId: z.string(), projectName: z.string(), status: z.string(), counts,
  comparison: comparison.nullable(), complete: z.boolean(),
  sourceType: z.enum(['local', 'github']), mode: z.string().default('static'), branch: z.string().nullable(), revision: z.string().nullable(),
  createdAt: z.string(), startedAt: z.string().nullable(), finishedAt: z.string().nullable(),
  sourceError: z.string().nullable(), labTargetUrl: z.string().nullable().optional(), labTargetUrls: z.array(z.string()).nullable().optional(),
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
