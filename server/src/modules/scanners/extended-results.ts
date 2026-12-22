import { z } from 'zod';
import { createHash, randomUUID } from 'node:crypto';
import { isAbsolute, relative, join } from 'node:path';
import type { findings } from '../../db/schema/index.js';
import { InputError, packageName, packageVersion } from '../projects/source.js';

type Finding = typeof findings.$inferInsert;
type Packages = Record<string, { name?: string; version?: string }>;
const identifier = z.string().regex(/^[A-Za-z0-9][A-Za-z0-9._-]{1,150}$/);
const normalizedSeverity = z.enum(['critical', 'high', 'medium', 'low', 'info', 'unknown']);
const advisory = z.object({
  id: identifier, aliases: z.array(identifier).max(100).default([]),
  database_specific: z.object({ severity: z.string().max(40).optional() }).optional(),
  severity: z.array(z.object({ type: z.string().max(20), score: z.string().max(200) })).optional(),
});
const osvReport = z.object({ results: z.array(z.object({
  source: z.object({ path: z.string().max(4096), type: z.literal('lockfile') }),
  packages: z.array(z.object({
    package: z.object({ name: packageName, version: packageVersion, ecosystem: z.literal('npm') }),
    vulnerabilities: z.array(advisory).max(5000).nullish(),
    groups: z.array(z.object({ ids: z.array(identifier).min(1) })).optional(),
  })).max(50000),
})).max(1) });

function severityOf(value: string | undefined) {
  const lower = value?.toLowerCase();
  const parsed = normalizedSeverity.safeParse(lower === 'moderate' ? 'medium' : lower);
  return parsed.success ? parsed.data : 'unknown';
}
const severityOrder = ['unknown', 'info', 'low', 'medium', 'high', 'critical'] as const;
function dedup(rows: Finding[]) {
  const unique = [...new Map(rows.map(row => [row.fingerprint, row])).values()];
  return { findings: unique, summary: { total: unique.length, duplicates: rows.length - unique.length } };
}
function fingerprint(values: unknown[]) {
  return createHash('sha256').update(JSON.stringify(values)).digest('hex');
}

export function normalizeOsv(stdout: string, code: number, directory: string, packages: Packages, runId: string) {
  if (code !== 0 && code !== 1) throw new Error('OSV scanner failed');
  const report = osvReport.parse(JSON.parse(stdout));
  const known = new Set<string>();
  const aliases = new Set<string>();
  const aliasesByPackage = new Map<string, Set<string>>();
  for (const [path, pkg] of Object.entries(packages)) {
    if (!path || !pkg.version) continue;
    const installed = path.split('node_modules/').at(-1)!;
    const key = JSON.stringify([pkg.name ?? installed, pkg.version]);
    const alias = JSON.stringify([installed, pkg.version]);
    known.add(key);
    aliases.add(alias);
    const names = aliasesByPackage.get(key) ?? new Set<string>();
    names.add(alias);
    aliasesByPackage.set(key, names);
  }
  if (!known.size || report.results.length !== 1) throw new Error('No OSV package coverage');
  const result = report.results[0]!;
  if (result.source.path !== 'package-lock.json' && result.source.path !== join(directory, 'package-lock.json')) throw new Error('Unexpected OSV source');
  const rows: Finding[] = [];
  const covered = new Set<string>();
  let processed = 0;
  for (const item of result.packages) {
    const { name, version } = item.package;
    const key = JSON.stringify([name, version]);
    if (!known.has(key) && !aliases.has(key)) throw new Error('Unknown OSV package');
    covered.add(key);
    const vulnerabilities = item.vulnerabilities ?? [];
    const byId = new Map(vulnerabilities.map(vulnerability => [vulnerability.id, vulnerability]));
    if (byId.size !== vulnerabilities.length) throw new Error('Duplicate OSV advisory IDs');
    const assigned = new Set<string>();
    const groups = item.groups ?? vulnerabilities.map(vulnerability => ({ ids: [vulnerability.id] }));
    for (const group of groups) {
      if (++processed > 20000) throw new Error('OSV finding limit exceeded');
      const members = group.ids.map(id => {
        const found = byId.get(id);
        if (!found || assigned.has(id)) throw new Error('Invalid OSV vulnerability group');
        assigned.add(id);
        return found;
      });
      const ids = [...new Set(members.flatMap(member => [member.id, ...member.aliases]))].sort();
      const primary = ids.find(id => /^GHSA-/.test(id)) ?? ids.find(id => /^CVE-/.test(id)) ?? ids[0]!;
      const ranked = members.map(member => ({ member, severity: severityOf(member.database_specific?.severity) })).sort((a, b) => severityOrder.indexOf(b.severity) - severityOrder.indexOf(a.severity))[0]!;
      const originalSeverity = ranked.member.database_specific?.severity;
      const cvssValues = [ranked.member, ...members.filter(member => member !== ranked.member)].flatMap(member => member.severity ?? [])
        .filter(value => /^CVSS_V[234]$/.test(value.type) && /^[A-Za-z0-9:/.+_()-]{1,200}$/.test(value.score));
      const vector = cvssValues.find(value => /^(?:[0-9](?:\.\d+)?|10(?:\.0+)?)$/.test(value.score)) ?? cvssValues[0];
      const numeric = vector && /^(?:[0-9](?:\.\d+)?|10(?:\.0+)?)$/.test(vector.score) ? Number(vector.score) : null;
      rows.push({
        id: randomUUID(), scannerRunId: runId, ruleId: `osv:${primary}`, category: 'sca', severity: ranked.severity,
        cvssScore: numeric, cvssVector: vector && numeric === null && /^(?:CVSS:[234]\.\d\/)?(?:[A-Z]{1,4}:[A-Z0-9]{1,6}\/)*[A-Z]{1,4}:[A-Z0-9]{1,6}$/.test(vector.score) ? `${vector.type}:${vector.score}` : null,
        originalSeverity: originalSeverity && /^(critical|high|medium|moderate|low|info|unknown)$/i.test(originalSeverity) ? originalSeverity : vector ? `${vector.type}:${vector.score}` : null,
        fingerprint: fingerprint(['osv-scanner', name, version, primary]), packageName: name, packageVersion: version,
        identifiers: ids, relativePath: 'package-lock.json', confidence: 'scanner-reported',
        title: `Known dependency vulnerability: ${name}`,
        description: `OSV reports advisory group ${primary} for this locked dependency. Review applicability and upgrade guidance.`,
      });
    }
    if (assigned.size !== vulnerabilities.length) throw new Error('Incomplete OSV advisory grouping');
  }
  // --all-packages enables coverage verification even when zero vulnerabilities are reported.
  for (const key of known) {
    if (!covered.has(key)) {
      const aliasCovered = [...(aliasesByPackage.get(key) ?? [])].some(alias => covered.has(alias));
      if (!aliasCovered) throw new Error('Incomplete OSV package coverage');
    }
  }
  if ((code === 0) !== (rows.length === 0)) throw new Error('Inconsistent OSV exit status');
  const normalized = dedup(rows);
  return { ...normalized, summary: { ...normalized.summary, packageVersions: known.size } };
}

const trivyReport = z.object({ SchemaVersion: z.number().int().positive(), Results: z.array(z.object({
  Target: z.string().max(4096), Type: z.enum(['dockerfile', 'kubernetes', 'cloudformation', 'azure-arm']),
  MisconfSummary: z.object({ Successes: z.number().int().nonnegative().default(0), Failures: z.number().int().nonnegative().default(0), Exceptions: z.number().int().nonnegative().default(0) }),
  Misconfigurations: z.array(z.object({
    ID: identifier, AVDID: identifier.optional(), Severity: z.enum(['UNKNOWN', 'LOW', 'MEDIUM', 'HIGH', 'CRITICAL']),
    Status: z.enum(['PASS', 'FAIL', 'EXCEPTION']),
    CauseMetadata: z.object({ StartLine: z.number().int().nonnegative().optional(), EndLine: z.number().int().nonnegative().optional() }).optional(),
  })).default([]),
})).max(20000).nullish() });

export function normalizeTrivy(stdout: string, code: number, directory: string, paths: Map<string, number>, runId: string) {
  if (code !== 0 && code !== 42) throw new Error('Trivy failed');
  const report = trivyReport.parse(JSON.parse(stdout));
  if (!report.Results?.length) {
    if (code === 0) throw new InputError('SCANNER_INCOMPATIBLE', 'No supported configuration files were checked by Trivy');
    throw new Error('Inconsistent Trivy result');
  }
  const rows: Finding[] = [];
  let checks = 0;
  let exceptions = 0;
  const targets = new Set<string>();
  for (const result of report.Results) {
    const path = isAbsolute(result.Target) ? relative(join(directory, 'source'), result.Target) : result.Target.startsWith('source/') ? result.Target.slice(7) : result.Target;
    const lines = paths.get(path);
    if (!lines || path.split('/').includes('..')) throw new Error('Invalid Trivy source location');
    targets.add(path);
    const summary = result.MisconfSummary;
    const statuses = { PASS: 0, FAIL: 0, EXCEPTION: 0 };
    for (const item of result.Misconfigurations) {
      if (++checks > 50000) throw new Error('Trivy check limit exceeded');
      statuses[item.Status]++;
      if (item.Status !== 'FAIL') continue;
      const line = item.CauseMetadata?.StartLine || null;
      const end = item.CauseMetadata?.EndLine || null;
      if ((line && line > lines) || (end && (end > lines || (line && end < line)))) throw new Error('Invalid Trivy source line');
      rows.push({
        id: randomUUID(), scannerRunId: runId, category: 'iac', ruleId: item.ID, severity: severityOf(item.Severity),
        originalSeverity: item.Severity, fingerprint: fingerprint(['trivy-config', item.ID, path, line, end]),
        title: `Configuration check failed: ${item.ID}`, description: 'Trivy reported a static configuration misconfiguration. Verify applicability and review the check guidance.',
        relativePath: path, line, identifiers: item.AVDID ? [item.AVDID] : [], redactedEvidence: '[REDACTED]', confidence: 'scanner-reported',
      });
    }
    if (statuses.FAIL !== summary.Failures || statuses.PASS !== summary.Successes || statuses.EXCEPTION !== summary.Exceptions) throw new Error('Inconsistent Trivy check totals');
    exceptions += statuses.EXCEPTION;
  }
  if (!checks && code === 0) throw new InputError('SCANNER_INCOMPATIBLE', 'No supported configuration checks ran');
  if ((code === 0) !== (rows.length === 0)) throw new Error('Inconsistent Trivy result');
  const normalized = dedup(rows);
  return { ...normalized, summary: { ...normalized.summary, checked: checks, checkedFiles: targets.size, exceptions, adapterRevision: 2 } };
}
