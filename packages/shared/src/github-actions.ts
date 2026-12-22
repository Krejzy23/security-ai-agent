import { z } from 'zod';
import { gateOutcomeSchema, gateSeverities, securityPolicySchema } from './security-policy.js';

export const ciScanners = ['npm-audit', 'semgrep', 'gitleaks'] as const;
export const ciScannerSchema = z.enum(ciScanners);
export const commitShaSchema = z.string().regex(/^[a-f0-9]{40}$/);
const repository = z
  .string()
  .max(140)
  .regex(/^[a-z0-9][a-z0-9-]{0,38}\/[a-z0-9_.-]{1,100}$/)
  .refine((value) => !/\/(?:\.{1,2}|.*\.git)$/.test(value));
const selections = z
  .array(ciScannerSchema)
  .min(1)
  .max(3)
  .refine((ids) => new Set(ids).size === ids.length);
export const ciWorkflowInputSchema = z
  .object({
    policyId: z.uuid(),
    engineRepository: repository,
    engineCommit: commitShaSchema,
    scanners: selections,
    networkConsent: z.boolean(),
    authorized: z.literal(true),
  })
  .strict()
  .refine((value) => !value.scanners.includes('npm-audit') || value.networkConsent);
export const ciPlanSchema = z
  .object({
    schemaVersion: z.literal(1),
    repository,
    engineRepository: repository,
    engineCommit: commitShaSchema,
    policy: securityPolicySchema,
    scanners: selections,
    networkConsent: z.boolean(),
    semgrepVersion: z.string().regex(/^1\.\d+\.\d+$/),
    gitleaksVersion: z.string().regex(/^8\.\d+\.\d+$/),
  })
  .strict()
  .refine(
    (plan) =>
      plan.policy.enabled &&
      plan.policy.config.findingScope === 'all' &&
      plan.policy.config.requiredScanners.every((id) => plan.scanners.some((scanner) => scanner === id)) &&
      (!plan.policy.config.blockSecrets || plan.scanners.includes('gitleaks')) &&
      (!plan.scanners.includes('npm-audit') || plan.networkConsent),
  );
export const workflowExportSchema = z.object({
  filename: z.literal('appsec-security.yml'),
  yaml: z.string().max(16000),
  plan: ciPlanSchema,
});
const amount = z.number().int().min(0).max(1000000);
export const ciResultSchema = z
  .object({
    schemaVersion: z.literal(1),
    repository,
    revision: commitShaSchema,
    engineCommit: commitShaSchema,
    runId: z.string().regex(/^\d{1,20}$/),
    runAttempt: z.string().regex(/^\d{1,10}$/),
    event: z.enum(['push', 'pull_request', 'workflow_dispatch']),
    policyId: z.uuid(),
    policyVersion: z.number().int().positive(),
    outcome: gateOutcomeSchema,
    scanners: z
      .array(
        z
          .object({
            id: ciScannerSchema,
            status: z.enum(['completed', 'failed', 'skipped', 'cancelled']),
            version: z
              .string()
              .regex(/^\d+\.\d+\.\d+$/)
              .nullable(),
          })
          .strict(),
      )
      .min(1)
      .max(3),
    checks: z
      .array(
        z
          .object({
            code: z.enum(['coverage', 'required_scanner', 'baseline', 'secrets', 'severity_limit', 'evaluation_error']),
            label: z.enum([
              'Scan coverage',
              'Block reported secrets',
              'Evaluation unavailable',
              'Comparable previous scan',
              ...ciScanners.map((id) => `Required scanner: ${id}`),
              ...gateSeverities.map((severity) => `Reported ${severity} findings`),
            ]),
            outcome: gateOutcomeSchema,
            actual: amount.nullable(),
            limit: amount.nullable(),
          })
          .strict(),
      )
      .min(1)
      .max(16),
  })
  .strict()
  .refine(
    (result) =>
      new Set(result.scanners.map((scanner) => scanner.id)).size === result.scanners.length &&
      result.outcome ===
        (result.checks.some((check) => check.outcome === 'failed')
          ? 'failed'
          : result.checks.some((check) => check.outcome === 'inconclusive')
            ? 'inconclusive'
            : 'passed') &&
      (result.outcome !== 'passed' ||
        result.scanners.every((scanner) => scanner.status === 'completed' && scanner.version !== null)),
  );
export type CiWorkflowInput = z.infer<typeof ciWorkflowInputSchema>;
export type CiPlan = z.infer<typeof ciPlanSchema>;
export type CiResult = z.infer<typeof ciResultSchema>;
export const ciRecordSchema = z.object({
  id: z.uuid(),
  projectId: z.uuid(),
  importedAt: z.string(),
  result: ciResultSchema,
});
export const ciHistorySchema = z.object({ records: z.array(ciRecordSchema), total: z.number().int().nonnegative() });
