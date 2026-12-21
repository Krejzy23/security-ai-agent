import { sqliteTable, text, integer, index, uniqueIndex, check } from 'drizzle-orm/sqlite-core';
import { sql } from 'drizzle-orm';

export const projects = sqliteTable('projects', {
  id: text('id').primaryKey(),
  name: text('name').notNull(),
  sourceType: text('source_type', { enum: ['local'] }).notNull(),
  sourceReference: text('source_reference').notNull(),
  createdAt: text('created_at').notNull(),
  updatedAt: text('updated_at').notNull(),
}, (table) => [
  uniqueIndex('projects_source_idx').on(table.sourceType, table.sourceReference),
  check('projects_source_type', sql`${table.sourceType} = 'local'`),
]);

export const scans = sqliteTable('scans', {
  id: text('id').primaryKey(),
  projectId: text('project_id').notNull().references(() => projects.id),
  mode: text('mode').notNull(),
  status: text('status', { enum: ['queued', 'running', 'completed', 'failed', 'cancelled'] }).notNull(),
  selectedScanners: text('selected_scanners', { mode: 'json' }).$type<string[]>().notNull(),
  sourceRevision: text('source_revision'),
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

export const findings = sqliteTable('findings', {
  id: text('id').primaryKey(),
  scannerRunId: text('scanner_run_id').notNull().references(() => scannerRuns.id),
  ruleId: text('rule_id').notNull(),
  fingerprint: text('fingerprint').notNull(),
  category: text('category').notNull(),
  originalSeverity: text('original_severity'),
  severity: text('severity', { enum: ['critical', 'high', 'medium', 'low', 'info', 'unknown'] }).notNull(),
  title: text('title').notNull(),
  description: text('description').notNull(),
  relativePath: text('relative_path'),
  line: integer('line'),
  packageName: text('package_name'),
  packageVersion: text('package_version'),
  identifiers: text('identifiers', { mode: 'json' }).$type<string[]>().notNull(),
  redactedEvidence: text('redacted_evidence'),
  confidence: text('confidence'),
  reviewStatus: text('review_status', { enum: ['unreviewed', 'confirmed', 'false_positive'] }).notNull().default('unreviewed'),
}, (table) => [
  index('findings_run_idx').on(table.scannerRunId),
  index('findings_fingerprint_idx').on(table.fingerprint),
  check('findings_severity', sql`${table.severity} in ('critical','high','medium','low','info','unknown')`),
  check('findings_review_status', sql`${table.reviewStatus} in ('unreviewed','confirmed','false_positive')`),
  check('findings_line', sql`${table.line} is null or ${table.line} > 0`),
]);
