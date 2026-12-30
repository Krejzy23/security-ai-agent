import { z } from 'zod';
import { zapDetailsSchema } from './zap.js';
export * from './zap.js';
import { remoteZapInputSchema } from './remote-zap.js';
export * from './remote-zap.js';
export * from './ai.js';
export * from './memory.js';
export * from './report.js';
export * from './vulnerability.js';
export * from './cve-monitor.js';
export * from './security-policy.js';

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

export const githubRepositorySchema = z.string().max(140).regex(/^[A-Za-z0-9](?:[A-Za-z0-9-]{0,38})\/[A-Za-z0-9_.-]{1,100}$/).refine(value => {
  const repository = value.split('/')[1];
  return repository !== '.' && repository !== '..' && !repository?.toLowerCase().endsWith('.git');
}).transform(value => value.toLowerCase());
export const githubBranchSchema = z.string().min(1).max(200).regex(/^[A-Za-z0-9_][A-Za-z0-9_./-]*$/).refine(value =>
  !value.includes('..') && !value.includes('//') && !value.endsWith('.') && !value.endsWith('/') &&
  value.split('/').every(part => !part.startsWith('.') && !part.endsWith('.lock')));
const localRegistrationSchema = z.object({
  name: z.string().trim().min(1).max(100),
  path: z.string().min(1).max(4096),
  sourceType: z.literal('local').optional(),
  authorized: z.literal(true),
}).strict();
const githubRegistrationSchema = z.object({
  name: z.string().trim().min(1).max(100),
  sourceType: z.literal('github'),
  repository: githubRepositorySchema,
  branch: githubBranchSchema,
  authorized: z.literal(true),
}).strict();
export const registerProjectSchema = z.union([localRegistrationSchema, githubRegistrationSchema]);
// Review accepts only a bare slug or an exact HTTPS GitHub repository URL.
export const assetReviewSchema = z.union([
  localRegistrationSchema.omit({ authorized: true }),
  githubRegistrationSchema.omit({ authorized: true }).extend({
    repository: z.string().max(180).transform(value =>
      value.replace(/^https:\/\/github\.com\//i, '').replace(/\/$/, '').replace(/\.git$/i, '')
    ).pipe(githubRepositorySchema),
  }),
]);
export type AssetReview = z.infer<typeof assetReviewSchema>;
export const assetPreviewSchema = z.object({
  reviewId: z.uuid(),
  target: assetReviewSchema,
  existingId: z.uuid().nullable(),
  environment: z.boolean(),
});
export const scannerIdSchema = z.enum(['npm-audit', 'semgrep', 'gitleaks', 'osv-scanner', 'trivy-config', 'zap-passive', 'zap-crawl', 'zap-active', 'expo-doctor', 'mobsf-static', 'mobsf-dynamic']);
export type ScannerId = z.infer<typeof scannerIdSchema>;
export const labScannerIds = ['zap-passive', 'zap-crawl', 'zap-active', 'expo-doctor', 'mobsf-static', 'mobsf-dynamic'] as const;
export type LabScannerId = typeof labScannerIds[number];
export function isLabScanner(id: string): id is LabScannerId {
  return (labScannerIds as readonly string[]).includes(id);
}
export const startScanSchema = z.object({
  retestOf: z.uuid().optional(),
  projectId: z.uuid(),
  scanners: z.array(scannerIdSchema).min(1).max(5).refine(ids => new Set(ids).size === ids.length).default(['npm-audit']),
  networkConsent: z.boolean().default(false),
  githubConsent: z.boolean().default(false),
  labConsent: z.boolean().default(false),
  activeConsent: z.boolean().default(false),
  branch: githubBranchSchema.optional(),
  remoteZap: remoteZapInputSchema.optional(),
}).strict().refine(value => !value.scanners.some(id => id === 'npm-audit' || id === 'osv-scanner') || value.networkConsent).refine(value => !value.scanners.some(isLabScanner) || (value.scanners.length === 1 && value.labConsent && !value.branch && !value.githubConsent)).refine(value => !value.scanners.some(id => id === 'zap-active' || id === 'mobsf-dynamic') || value.activeConsent).refine(value => !value.remoteZap || (value.scanners.length === 1 && (value.remoteZap.crawlUrls ? value.scanners[0] === 'zap-crawl' : value.scanners[0] === 'zap-passive') && value.labConsent && value.networkConsent && !value.activeConsent));
export const projectSchema = z.object({
  approval: z.enum(['environment', 'browser', 'revoked']).optional(),
  id: z.string(), name: z.string(), sourceReference: z.string(),
  sourceType: z.enum(['local', 'github']),
  defaultBranch: z.string().nullable(),
  lab: z.object({ zapUrl: z.string().optional(), zapCrawlUrls: z.array(z.string()).optional(), zapActiveUrl: z.string().optional(), artifact: z.string().optional(), dynamicAndroid: z.object({ sha256: z.string(), packageName: z.string(), activity: z.string() }).optional(), expo: z.boolean().optional() }).optional(),
});
export const scanSchema = z.object({
  retestOf: z.uuid().nullable().optional(),
  id: z.string(), projectId: z.string(), status: z.enum(['queued', 'running', 'completed', 'failed', 'cancelled']),
  createdAt: z.string(),
  mode: z.string().default('static'),
  sourceBranch: z.string().nullable(),
  sourceRevision: z.string().nullable(),
  sourceError: z.string().nullable(),
  labTargetUrl: z.string().nullable().optional(),
  labTargetUrls: z.array(z.string()).nullable().optional(),
});
export const scanDetailSchema = scanSchema.extend({
  selectedScanners: z.array(scannerIdSchema).optional(),
  runs: z.array(z.object({ id: z.string(), scannerId: z.string(), status: z.string(), version: z.string().nullable(), safeError: z.string().nullable(), summary: z.record(z.string(), z.number()).nullable() })),
});
export const findingSchema = z.object({
  id: z.string(), title: z.string(), description: z.string(), severity: z.string(), ruleId: z.string(),
  packageName: z.string().nullable(), packageVersion: z.string().nullable(), relativePath: z.string().nullable(), identifiers: z.array(z.string()),
  line: z.number().nullable(), category: z.string(), originalSeverity: z.string().nullable(), confidence: z.string().nullable(), fingerprint: z.string(), scannerRunId: z.string(), redactedEvidence: z.string().nullable(),
  reviewStatus: z.enum(['unreviewed', 'confirmed', 'false_positive']),
  zap: zapDetailsSchema.nullable().optional(),
});
export * from './github-actions.js';

export * from './trend.js';

export * from './dependencies.js';

export * from './network.js';

export * from './fix-plan.js';
export * from './pdf-report.js';
