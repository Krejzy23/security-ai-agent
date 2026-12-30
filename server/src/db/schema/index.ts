import { sqliteTable, text, integer, real, index, uniqueIndex, check } from 'drizzle-orm/sqlite-core';
import { sql } from 'drizzle-orm';
import type { AnySQLiteColumn } from 'drizzle-orm/sqlite-core';
import type { Workflow, AssetCriticality, AiAssessment, AiProviderId, AiTool, SecurityPolicyConfig, GateResult, CiResult, ZapObservation } from '@appsec/shared';

export const projects = sqliteTable('projects', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  sourceType: text('source_type', { enum: ['local', 'github'] }).notNull(),
  sourceReference: text('source_reference').notNull(),
  defaultBranch: text('default_branch'),
  createdAt: text('created_at').notNull(),
  updatedAt: text('updated_at').notNull(),
}, (table) => [
  uniqueIndex('projects_source_idx').on(table.sourceType, table.sourceReference),
  check('projects_source_type', sql`(${table.sourceType} = 'local' and ${table.defaultBranch} is null) or (${table.sourceType} = 'github' and ${table.defaultBranch} is not null)`),
]);

export const assetApprovals = sqliteTable('asset_approvals', {
  projectId: text('project_id').primaryKey().references(() => projects.id, { onDelete: 'cascade' }),
  sourceType: text('source_type').notNull(),
  sourceReference: text('source_reference').notNull(),
  branch: text('branch'),
  approvedAt: text('approved_at').notNull(),
});

export const scans = sqliteTable('scans', {
  id: text('id').primaryKey(),
  projectId: text('project_id').notNull().references(() => projects.id),
  mode: text('mode').notNull(),
  status: text('status', { enum: ['queued', 'running', 'completed', 'failed', 'cancelled'] }).notNull(),
  // Keep the original UUID even if the baseline is deleted. Never silently substitute another scan.
  retestOf: text('retest_of'),
  selectedScanners: text('selected_scanners', { mode: 'json' }).$type<string[]>().notNull(),
  sourceRevision: text('source_revision'),
  sourceBranch: text('source_branch'),
  sourceError: text('source_error'),
  labTargetUrl: text('lab_target_url'),
  labTargetUrls: text('lab_target_urls', { mode: 'json' }).$type<string[]>(),
  createdAt: text('created_at').notNull(),
  startedAt: text('started_at'),
  finishedAt: text('finished_at'),
}, (table) => [index('scans_project_idx').on(table.projectId, table.createdAt),
  check('scans_status', sql`${table.status} in ('queued','running','completed','failed','cancelled')`)]);

export const scannerRuns = sqliteTable('scanner_runs', {
  id: text('id').primaryKey(),
  scanId: text('scan_id').notNull().references(() => scans.id),
  scannerId: text('scanner_id').notNull(),
  version: text('version'),
  status: text('status', { enum: ['queued', 'running', 'completed', 'failed', 'cancelled', 'skipped'] }).notNull(),
  startedAt: text('started_at'),
  finishedAt: text('finished_at'),
  safeError: text('safe_error'),
  summary: text('summary', { mode: 'json' }).$type<Record<string, number>>(),
}, (table) => [
  index('scanner_runs_scan_idx').on(table.scanId),
  uniqueIndex('scanner_runs_scan_id_idx').on(table.scanId, table.id),
  check('scanner_runs_status', sql`${table.status} in ('queued','running','completed','failed','cancelled','skipped')`),
]);

export const networkCaptures = sqliteTable('network_captures', {
  id: text('id').primaryKey(),
  projectId: text('project_id').notNull().references(() => projects.id, { onDelete: 'cascade' }),
  createdAt: text('created_at').notNull(),
  primaryHost: text('primary_host').notNull(),
  requests: integer('requests').notNull(),
  metrics: text('metrics', { mode: 'json' }).$type<import('@appsec/shared').NetworkInput>().notNull(),
}, table => [index('capture_project_idx').on(table.projectId, table.createdAt)]);

export const dependencySnapshots = sqliteTable('dependency_snapshots', {
  scanId: text('scan_id').primaryKey().references(() => scans.id, { onDelete: 'cascade' }),
  inventory: text('inventory', { mode: 'json' }).notNull().$type<import('@appsec/shared').DependencySnapshot>(),
});

export const findings = sqliteTable('findings', {
  id: text('id').primaryKey(),
  scannerRunId: text('scanner_run_id').notNull().references(() => scannerRuns.id),
  ruleId: text('rule_id').notNull(),
  fingerprint: text('fingerprint').notNull(),
  category: text('category').notNull(),
  originalSeverity: text('original_severity'),
  cvssScore: real('cvss_score'),
  cvssVector: text('cvss_vector'),
  severity: text('severity', { enum: ['critical', 'high', 'medium', 'low', 'info', 'unknown'] }).notNull(),
  title: text('title').notNull(),
  description: text('description').notNull(),
  relativePath: text('relative_path'),
  line: integer('line'),
  npmFix: text('npm_fix', { mode: 'json' }).$type<import('@appsec/shared').NpmFix>(),
  packageName: text('package_name'),
  packageVersion: text('package_version'),
  identifiers: text('identifiers', { mode: 'json' }).$type<string[]>().notNull(),
  redactedEvidence: text('redacted_evidence'),
  zapObservation: text('zap_observation', { mode: 'json' }).$type<ZapObservation>(),
  confidence: text('confidence'),
  reviewStatus: text('review_status', { enum: ['unreviewed', 'confirmed', 'false_positive'] }).notNull().default('unreviewed'),
}, (table) => [
  index('findings_run_idx').on(table.scannerRunId),
  index('findings_fingerprint_idx').on(table.fingerprint),
  check('findings_severity', sql`${table.severity} in ('critical','high','medium','low','info','unknown')`),
  check('findings_review_status', sql`${table.reviewStatus} in ('unreviewed','confirmed','false_positive')`),
  check('findings_line', sql`${table.line} is null or ${table.line} > 0`),
]);

// Report requests have no finding and store usage only, never commentary.
export const pdfUsage = sqliteTable('pdf_usage', {
  id: text('id').primaryKey(),
  scanId: text('scan_id').notNull().references(() => scans.id, { onDelete: 'cascade' }),
  model: text('model').notNull(),
  approvedAt: text('approved_at').notNull(),
  finishedAt: text('finished_at'),
  estimatedInputTokens: integer('estimated_input_tokens').notNull(),
  maxOutputTokens: integer('max_output_tokens').notNull(),
  inputTokens: integer('input_tokens'),
  outputTokens: integer('output_tokens'),
}, table => [
  index('pdf_usage_scan_idx').on(table.scanId),
  index('pdf_usage_day_idx').on(table.approvedAt),
]);

export const aiActions = sqliteTable('ai_actions', {
  id: text('id').primaryKey(),
  scanId: text('scan_id').notNull().references(() => scans.id),
  findingId: text('finding_id').notNull().references(() => findings.id),
  parentId: text('parent_id').references((): AnySQLiteColumn => aiActions.id),
  tool: text('tool').$type<AiTool>(),
  provider: text('provider').$type<AiProviderId>().notNull(),
  model: text('model').notNull(),
  status: text('status', { enum: ['pending', 'running', 'completed', 'failed', 'rejected'] }).notNull(),
  context: text('context').notNull(),
  result: text('result', { mode: 'json' }).$type<AiAssessment>(),
  safeError: text('safe_error'),
  estimatedInputTokens: integer('estimated_input_tokens').notNull(),
  maxOutputTokens: integer('max_output_tokens').notNull(),
  reservedCostMicros: integer('reserved_cost_micros').notNull(),
  inputRate: text('input_rate').notNull(),
  outputRate: text('output_rate').notNull(),
  inputTokens: integer('input_tokens'),
  outputTokens: integer('output_tokens'),
  estimatedCostMicros: integer('estimated_cost_micros'),
  createdAt: text('created_at').notNull(),
  approvedAt: text('approved_at'),
  finishedAt: text('finished_at'),
  experiment: text('experiment', { mode: 'json' }).$type<import('@appsec/shared').AiExperiment>(),
  memoryEntryIds: text('memory_entry_ids', { mode: 'json' }).$type<string[]>().notNull().default([]),
}, table => [
  index('ai_actions_scan_idx').on(table.scanId),
  index('ai_actions_approved_idx').on(table.approvedAt),
  uniqueIndex('ai_actions_parent_idx').on(table.parentId),
  check('ai_actions_provider', sql`${table.provider} in ('openai','ollama')`),
  check('ai_actions_status', sql`${table.status} in ('pending','running','completed','failed','rejected')`),
  check('ai_actions_tool', sql`${table.tool} is null or ${table.tool} in ('scan_summary','related_findings')`),
]);

export const memoryEntries = sqliteTable('memory_entries', {
  id: text('id').primaryKey(),
  projectId: text('project_id').notNull().references(() => projects.id),
  scanId: text('scan_id').references(() => scans.id),
  findingId: text('finding_id').references(() => findings.id),
  actionId: text('action_id').references(() => aiActions.id),
  kind: text('kind', { enum: ['finding_review', 'ai_feedback', 'project_note', 'test_observation'] }).notNull(),
  verdict: text('verdict', { enum: ['unreviewed', 'confirmed', 'false_positive'] }),
  expectedPriority: text('expected_priority', { enum: ['urgent', 'high', 'normal', 'low', 'unknown'] }),
  explanationRating: text('explanation_rating', { enum: ['helpful', 'partial', 'incorrect'] }),
  remediationRating: text('remediation_rating', { enum: ['helpful', 'partial', 'incorrect'] }),
  applied: integer('applied', {mode:'boolean'}),
  retestScanId: text('retest_scan_id').references(()=>scans.id, {onDelete:'set null'}),
  observation: text('observation',{enum:['observed','not_observed','inconclusive']}),
  rating: text('rating', { enum: ['helpful', 'partial', 'incorrect'] }),
  outcome: text('outcome', { enum: ['passed', 'failed', 'inconclusive'] }),
  note: text('note').notNull(),
  remembered: integer('remembered', { mode: 'boolean' }).notNull().default(false),
  createdAt: text('created_at').notNull(),
  revokedAt: text('revoked_at'),
}, table => [
  index('memory_project_idx').on(table.projectId, table.createdAt),
  index('memory_finding_idx').on(table.findingId, table.createdAt),
  index('memory_action_idx').on(table.actionId, table.createdAt),
  check('memory_kind', sql`${table.kind} in ('finding_review','ai_feedback','project_note','test_observation')`),
  check('memory_verdict', sql`${table.verdict} is null or ${table.verdict} in ('unreviewed','confirmed','false_positive')`),
  check('memory_priority', sql`${table.expectedPriority} is null or ${table.expectedPriority} in ('urgent','high','normal','low','unknown')`),
  check('memory_rating', sql`${table.rating} is null or ${table.rating} in ('helpful','partial','incorrect')`),
  check('memory_outcome', sql`${table.outcome} is null or ${table.outcome} in ('passed','failed','inconclusive')`),
  check('memory_scope', sql`(${table.kind} = 'project_note' and ${table.scanId} is null and ${table.findingId} is null and ${table.actionId} is null) or (${table.kind} in ('finding_review','test_observation') and ${table.scanId} is not null and ${table.findingId} is not null and ${table.actionId} is null) or (${table.kind} = 'ai_feedback' and ${table.scanId} is not null and ${table.findingId} is not null and ${table.actionId} is not null)`),
]);

// Aggregate usage survives scan deletion so deleting history cannot reset a daily AI budget.
export const deletedScanAiUsage = sqliteTable('deleted_scan_ai_usage', {
  day: text('day').notNull(),
  provider: text('provider').$type<AiProviderId>().notNull(),
  model: text('model').notNull(),
  actualInput: integer('actual_input').notNull(),
  actualOutput: integer('actual_output').notNull(),
  chargedTokens: integer('charged_tokens').notNull(),
  costMicros: integer('cost_micros').notNull(),
  unknownCalls: integer('unknown_calls').notNull(),
}, table => [uniqueIndex('deleted_scan_ai_usage_day_provider_model_idx').on(table.day, table.provider, table.model)]);

export const vulnerabilityWorkflows = sqliteTable('vulnerability_workflows', {
  id: text('id').primaryKey(),
  projectId: text('project_id').notNull().references(() => projects.id),
  status: text('status', { enum: ['open', 'in_progress', 'accepted_risk', 'resolved'] }).notNull(),
  priority: text('priority', { enum: ['unset', 'urgent', 'high', 'normal', 'low'] }).notNull(),
  assignee: text('assignee').notNull(),
  note: text('note').notNull(),
  dueDate: text('due_date'),
  updatedAt: text('updated_at').notNull(),
}, table => [
  check('vulnerability_status', sql`${table.status} in ('open','in_progress','accepted_risk','resolved')`),
  check('vulnerability_priority', sql`${table.priority} in ('unset','urgent','high','normal','low')`),
]);

export const vulnerabilityWorkflowEvents = sqliteTable('vulnerability_workflow_events', {
  id: integer('id').primaryKey({ autoIncrement: true }),
  verification: text('verification', { mode: 'json' }).$type<{
    baselineId: string; retestId: string; baselineRevision: string | null; retestRevision: string | null;
  }>(),
  vulnerabilityId: text('vulnerability_id').notNull().references(() => vulnerabilityWorkflows.id),
  previous: text('previous', { mode: 'json' }).$type<Workflow>(),
  current: text('current', { mode: 'json' }).$type<Workflow>().notNull(),
  reason: text('reason').notNull(),
  createdAt: text('created_at').notNull(),
}, table => [index('vulnerability_events_idx').on(table.vulnerabilityId, table.id)]);

export const assetRisks = sqliteTable('asset_risks', {
  projectId: text('project_id').primaryKey().references(() => projects.id),
  criticality: text('criticality').$type<AssetCriticality>().notNull(),
}, table => [check('asset_risk_criticality', sql`${table.criticality} in ('low','normal','high','critical')`)]);

export const cveSchedules = sqliteTable('cve_schedules', {
  id: text('id').primaryKey(),
  projectId: text('project_id').notNull().references(() => projects.id),
  // Empty branch is the canonical local-source scope and keeps uniqueness enforceable in SQLite.
  branch: text('branch').notNull(),
  sourceReference: text('source_reference').notNull(),
  intervalHours: integer('interval_hours').$type<6 | 24 | 168>().notNull(),
  enabled: integer('enabled', { mode: 'boolean' }).notNull(),
  githubConsent: integer('github_consent', { mode: 'boolean' }).notNull(),
  consentAt: text('consent_at').notNull(),
  nextRunAt: text('next_run_at'),
  createdAt: text('created_at').notNull(),
}, table => [
  uniqueIndex('cve_schedule_scope_idx').on(table.projectId, table.branch),
  index('cve_schedule_due_idx').on(table.enabled, table.nextRunAt),
  check('cve_schedule_interval', sql`${table.intervalHours} in (6,24,168)`),
]);

export const cveMonitorRuns = sqliteTable('cve_monitor_runs', {
  id: text('id').primaryKey(),
  scheduleId: text('schedule_id').notNull().references(() => cveSchedules.id),
  scanId: text('scan_id').references(() => scans.id, { onDelete: 'set null' }),
  status: text('status', { enum: ['starting','queued','running','completed','failed','cancelled'] }).notNull(),
  consentAt: text('consent_at').notNull(),
  startedAt: text('started_at').notNull(),
  finishedAt: text('finished_at'),
  cveCount: integer('cve_count'),
  newCount: integer('new_count'),
  error: text('error'),
}, table => [
  uniqueIndex('cve_run_scan_idx').on(table.scanId),
  index('cve_run_schedule_idx').on(table.scheduleId, table.startedAt),
  check('cve_run_status', sql`${table.status} in ('starting','queued','running','completed','failed','cancelled')`),
]);

export const cveObservations = sqliteTable('cve_observations', {
  id: text('id').primaryKey(),
  scheduleId: text('schedule_id').notNull().references(() => cveSchedules.id),
  monitorRunId: text('monitor_run_id').references(() => cveMonitorRuns.id),
  cve: text('cve').notNull(),
  packageName: text('package_name').notNull(),
  packageVersion: text('package_version'),
  severity: text('severity').notNull(),
  firstSeen: text('first_seen').notNull(),
  alerted: integer('alerted', { mode: 'boolean' }).notNull(),
  readAt: text('read_at'),
}, table => [
  uniqueIndex('cve_observation_identity_idx').on(table.scheduleId, table.cve, table.packageName),
  index('cve_observation_alert_idx').on(table.alerted, table.readAt, table.firstSeen),
]);

export const securityPolicies = sqliteTable('security_policies', {
  id: text('id').primaryKey(),
  projectId: text('project_id').notNull().references(() => projects.id),
  version: integer('version').notNull(),
  enabled: integer('enabled', { mode: 'boolean' }).notNull(),
  config: text('config', { mode: 'json' }).$type<SecurityPolicyConfig>().notNull(),
  createdAt: text('created_at').notNull(),
}, table => [uniqueIndex('security_policy_version_idx').on(table.projectId, table.version), check('security_policy_version', sql`${table.version} > 0`)]);

export const scanPolicyBindings = sqliteTable('scan_policy_bindings', {
  scanId: text('scan_id').primaryKey().references(() => scans.id, { onDelete: 'cascade' }),
  policyId: text('policy_id').notNull().references(() => securityPolicies.id),
});

export const securityGateEvaluations = sqliteTable('security_gate_evaluations', {
  id: text('id').primaryKey(),
  scanId: text('scan_id').notNull().references(() => scans.id, { onDelete: 'cascade' }),
  policyId: text('policy_id').notNull().references(() => securityPolicies.id),
  origin: text('origin', { enum: ['automatic', 'manual'] }).notNull(),
  evaluatedAt: text('evaluated_at').notNull(),
  result: text('result', { mode: 'json' }).$type<GateResult>().notNull(),
}, table => [uniqueIndex('security_gate_scan_policy_idx').on(table.scanId, table.policyId), index('security_gate_history_idx').on(table.evaluatedAt), check('security_gate_origin', sql`${table.origin} in ('automatic','manual')`)]);

export const ciRunImports = sqliteTable('ci_run_imports', {
  id: text('id').primaryKey(),
  projectId: text('project_id').notNull().references(() => projects.id),
  runId: text('run_id').notNull(),
  runAttempt: text('run_attempt').notNull(),
  importedAt: text('imported_at').notNull(),
  result: text('result', { mode: 'json' }).$type<CiResult>().notNull(),
}, table => [uniqueIndex('ci_import_run_idx').on(table.projectId, table.runId, table.runAttempt), index('ci_import_history_idx').on(table.projectId, table.importedAt)]);
