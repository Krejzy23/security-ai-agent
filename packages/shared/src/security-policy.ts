import { z } from 'zod';

export const staticPolicyScanners = ['npm-audit', 'semgrep', 'gitleaks', 'osv-scanner', 'trivy-config'] as const;
export const gateSeverities = ['critical', 'high', 'medium', 'low', 'info', 'unknown'] as const;
export const gateOutcomes = ['passed', 'failed', 'inconclusive'] as const;
export const policyScannerSchema = z.enum(staticPolicyScanners);
export const gateSeveritySchema = z.enum(gateSeverities);
export const gateOutcomeSchema = z.enum(gateOutcomes);
const threshold = z.number().int().min(0).max(1000000).nullable();
export const securityPolicyConfigSchema = z.object({
  findingScope: z.enum(['all', 'new']),
  limits: z.object({ critical: threshold, high: threshold, medium: threshold, low: threshold, info: threshold, unknown: threshold }).strict(),
  requiredScanners: z.array(policyScannerSchema).max(staticPolicyScanners.length).refine(ids => new Set(ids).size === ids.length),
  blockSecrets: z.boolean(),
  blockIncomplete: z.boolean(),
}).strict();
export const securityPolicyInputSchema = z.object({ expectedVersion: z.number().int().positive().nullable(), enabled: z.boolean(), config: securityPolicyConfigSchema }).strict();
export const securityPolicySchema = z.object({ id: z.uuid(), projectId: z.uuid(), version: z.number().int().positive(), enabled: z.boolean(), config: securityPolicyConfigSchema, createdAt: z.string() });
export const gateCheckSchema = z.object({
  code: z.enum(['coverage', 'required_scanner', 'baseline', 'secrets', 'severity_limit', 'evaluation_error']),
  label: z.string(), outcome: gateOutcomeSchema, detail: z.string(), actual: z.number().int().nonnegative().nullable(), limit: threshold,
  findingIds: z.array(z.string()).max(20),
});
export const gateResultSchema = z.object({
  outcome: gateOutcomeSchema, checks: z.array(gateCheckSchema),
  baselineScanId: z.string().nullable(), comparableScanners: z.array(z.string()), excludedScanners: z.array(z.string()),
});
export const gateEvaluationSchema = z.object({
  id: z.uuid(), scanId: z.string(), projectId: z.uuid(), policy: securityPolicySchema,
  origin: z.enum(['automatic', 'manual']), evaluatedAt: z.string(), result: gateResultSchema,
});
export const scanGateSchema = z.object({
  scanId: z.string(), projectId: z.uuid(), state: z.enum(['not_configured', 'not_applicable', 'pending', 'unevaluated', ...gateOutcomes]),
  boundPolicy: securityPolicySchema.nullable(), activePolicy: securityPolicySchema.nullable(), primaryEvaluation: gateEvaluationSchema.nullable(), evaluations: z.array(gateEvaluationSchema),
});
export const gateHistorySchema = z.object({ evaluations: z.array(gateEvaluationSchema), total: z.number().int().nonnegative() });
export type SecurityPolicyConfig = z.infer<typeof securityPolicyConfigSchema>;
export type SecurityPolicyInput = z.infer<typeof securityPolicyInputSchema>;
export type SecurityPolicy = z.infer<typeof securityPolicySchema>;
export type GateCheck = z.infer<typeof gateCheckSchema>;
export type GateResult = z.infer<typeof gateResultSchema>;
export type GateEvaluation = z.infer<typeof gateEvaluationSchema>;
export type ScanGate = z.infer<typeof scanGateSchema>;
export type GateOutcome = z.infer<typeof gateOutcomeSchema>;

export const policyHistorySchema = z.object({ current: securityPolicySchema.nullable(), versions: z.array(securityPolicySchema), total: z.number().int().nonnegative() });

export const gateHistoryFilterSchema = z.object({
  projectId: z.uuid().optional(),
  origin: z.enum(['manual','automatic']).optional(),
  outcome: gateOutcomeSchema.optional(),
}).strict();
export type GateHistoryFilter = z.infer<typeof gateHistoryFilterSchema>;
export const gateOverviewSchema = z.array(z.object({
  projectId:z.uuid(),
  policy:securityPolicySchema.nullable(),
  scan:z.object({id:z.uuid(),createdAt:z.string(),status:z.string(),revision:z.string().nullable()}).nullable(),
  state:z.enum(['no_scan','disabled','missing_policy','pending','outdated','unevaluated',...gateOutcomes]),
  ci:z.object({importedAt:z.string(),outcome:gateOutcomeSchema,version:z.number(),revision:z.string(),current:z.boolean()}).nullable(),
}));
export type GateOverview = z.infer<typeof gateOverviewSchema>;
export const policyPreviewSchema = z.object({
  recorded: z.object({version:z.number().int().positive(),outcome:gateOutcomeSchema}).nullable(),
  scanId:z.uuid(),createdAt:z.string(),result:gateResultSchema});
