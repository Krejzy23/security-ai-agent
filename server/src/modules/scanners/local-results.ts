import { createHash, randomUUID } from 'node:crypto';
import { isAbsolute, relative, join } from 'node:path';
import { z } from 'zod';
import type { findings } from '../../db/schema/index.js';
import { semgrepRules } from './local-rules.js';

type Finding = typeof findings.$inferInsert;
const lineNumber = z.number().int().positive();
const ruleId = z.string().regex(/^[a-zA-Z0-9._-]{1,160}$/);
const semgrepReport = z.object({
  paths: z.object({
    skipped: z.array(z.unknown()).max(50000).nullish(),
    scanned: z.array(z.string().max(4096)).max(50000).optional() }).nullish(),
  results: z.array(z.object({ check_id: ruleId, path: z.string().max(4096), start: z.object({ line: lineNumber, col: lineNumber.optional() }),
    extra: z.object({ severity: z.enum(['ERROR', 'WARNING', 'INFO']) }) })).max(20000),
  errors: z.array(z.unknown()),
});
const gitleaksReport = z.array(z.object({ RuleID: ruleId, File: z.string().max(4096), StartLine: lineNumber, StartColumn: z.number().int().nonnegative().optional(), EndColumn: z.number().int().nonnegative().optional() })).max(20000);

function location(path: string, directory: string, paths: Map<string, number>, line: number) {
  const source = join(directory, 'source');
  const candidate = isAbsolute(path) ? relative(source, path) : path.startsWith('source/') ? path.slice(7) : path;
  const lines = paths.get(candidate);
  if (!lines || line > lines || candidate.split('/').includes('..')) throw new Error('Unrecognized scanner location');
  return candidate;
}

function normalized(runId: string, scanner: string, rule: string, path: string, line: number, columns: number[], severity: Finding['severity'], originalSeverity: string | null, title: string, description: string, category: string): Finding {
  return {
    id: randomUUID(), scannerRunId: runId, ruleId: rule, category, severity, originalSeverity, title, description,
    fingerprint: createHash('sha256').update(JSON.stringify([scanner, rule, path, line, columns])).digest('hex'),
    relativePath: path, line, identifiers: [], confidence: 'scanner-reported', redactedEvidence: '[REDACTED]',
  };
}
function deduplicate(rows: Finding[]) {
  const findings = [...new Map(rows.map(row => [row.fingerprint, row])).values()];
  return { findings, summary: { total: findings.length, duplicates: rows.length - findings.length } };
}

export function normalizeSemgrep(stdout: string, code: number, directory: string, paths: Map<string, number>, runId: string) {
  if (code !== 0) throw new Error('Semgrep failed');
  const report = semgrepReport.parse(JSON.parse(stdout));
  if (report.errors.length) throw new Error('Semgrep reported scan errors');
  const resultSet = deduplicate(report.results.map(result => {
    const rule = semgrepRules.rules.find(item => item.id === result.check_id);
    if (!rule || result.extra.severity !== rule.severity) throw new Error('Unexpected Semgrep rule');
    const path = location(result.path, directory, paths, result.start.line);
    return normalized(runId, 'semgrep', rule.id, path, result.start.line, [result.start.col ?? 0], 'medium', result.extra.severity, rule.message, 'Static pattern matched. Review the source and verify exploitability.', 'sast');
  }));
  // Retain counts only. Untrusted report paths must belong to this immutable snapshot.
  const reported = report.paths?.scanned;
  if (!reported) return resultSet;
  const scanned = new Set(reported.map(path => location(path, directory, paths, 1)));
  if (resultSet.findings.some(row => !scanned.has(row.relativePath!))) {
    throw new Error('Inconsistent Semgrep coverage');
  }
  // The snapshot includes inputs outside the enabled rules' language scope.
  // Only an empty check or an explicit non-scope skip is evidence of a gap.
  const unreportedFiles = paths.size - scanned.size;
  const skippedChecks = (report.paths?.skipped ?? []).filter(entry => {
    if (!entry || typeof entry !== 'object' || !('reason' in entry)) return true;
    return entry.reason !== 'wrong_language' && entry.reason !== 'no_applicable_rules';
  }).length;
  const exceptions = scanned.size === 0 ? Math.max(1, skippedChecks) : skippedChecks;
  return { ...resultSet, summary: { ...resultSet.summary, reportedFiles: scanned.size, unreportedFiles, exceptions } };
}

export function normalizeGitleaks(stdout: string, code: number, directory: string, paths: Map<string, number>, runId: string) {
  if (code !== 0 && code !== 42) throw new Error('Gitleaks failed');
  const report = gitleaksReport.parse(JSON.parse(stdout));
  if ((code === 0) !== (report.length === 0)) throw new Error('Inconsistent Gitleaks output');
  return deduplicate(report.map(result => {
    const path = location(result.File, directory, paths, result.StartLine);
    return normalized(runId, 'gitleaks', result.RuleID, path, result.StartLine, [result.StartColumn ?? 0, result.EndColumn ?? 0], 'high', null, `Potential exposed secret: ${result.RuleID}`, 'A secret detection rule matched this location. Verify and rotate affected credentials if confirmed.', 'secret');
  }));
}
