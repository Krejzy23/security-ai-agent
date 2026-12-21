import { z } from 'zod';

export const healthResponseSchema = z.object({
  data: z.object({
    status: z.enum(['ok', 'unavailable']),
    database: z.enum(['connected', 'unavailable']),
  }),
});

export const errorResponseSchema = z.object({
  error: z.object({ code: z.string(), message: z.string() }),
});

export type HealthResponse = z.infer<typeof healthResponseSchema>;
export type ErrorResponse = z.infer<typeof errorResponseSchema>;

export const registerProjectSchema = z.object({
  name: z.string().trim().min(1).max(100),
  path: z.string().min(1).max(4096),
  authorized: z.literal(true),
}).strict();
export const scannerIdSchema = z.enum(['npm-audit', 'semgrep', 'gitleaks']);
export type ScannerId = z.infer<typeof scannerIdSchema>;
export const startScanSchema = z.object({
  projectId: z.uuid(),
  scanners: z.array(scannerIdSchema).min(1).max(3).refine(ids => new Set(ids).size === ids.length).default(['npm-audit']),
  networkConsent: z.boolean().default(false),
}).strict().refine(value => !value.scanners.includes('npm-audit') || value.networkConsent);
export const projectSchema = z.object({
  id: z.string(), name: z.string(), sourceReference: z.string(),
});
export const scanSchema = z.object({
  id: z.string(), projectId: z.string(), status: z.enum(['queued', 'running', 'completed', 'failed', 'cancelled']),
  createdAt: z.string(),
});
export const scanDetailSchema = scanSchema.extend({
  runs: z.array(z.object({ scannerId: z.string(), status: z.string(), version: z.string().nullable(), safeError: z.string().nullable(), summary: z.record(z.string(), z.number()).nullable() })),
});
export const findingSchema = z.object({
  id: z.string(), title: z.string(), description: z.string(), severity: z.string(), ruleId: z.string(),
  packageName: z.string().nullable(), packageVersion: z.string().nullable(), relativePath: z.string().nullable(), identifiers: z.array(z.string()),
  line: z.number().nullable(), category: z.string(), scannerRunId: z.string(), redactedEvidence: z.string().nullable(),
});
