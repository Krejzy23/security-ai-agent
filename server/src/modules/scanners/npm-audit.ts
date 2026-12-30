import { z } from 'zod';
import { createHash, randomUUID } from 'node:crypto';
import { packageName, packageVersion } from '../projects/source.js';
import type { findings } from '../../db/schema/index.js';

const severity = z.enum(['info', 'low', 'moderate', 'high', 'critical']);
const advisory = z.object({ source: z.number().int().positive(), name: packageName, severity, cwe: z.array(z.string().regex(/^CWE-\d{1,8}$/)).optional(), url: z.string().optional(), cvss: z.object({ score: z.unknown().optional(), vectorString: z.unknown().optional() }).nullish() });
const fixHint = z.union([z.boolean(), z.object({
  name: packageName, version: packageVersion, isSemVerMajor: z.boolean(),
})]).optional().catch(undefined);
const vulnerability = z.object({ fixAvailable: fixHint, name: packageName, severity, via: z.array(z.union([packageName, advisory])).min(1), nodes: z.array(z.string()).min(1) });
const report = z.object({
  auditReportVersion: z.literal(2),
  vulnerabilities: z.record(packageName, vulnerability),
  metadata: z.object({ vulnerabilities: z.object({ info: z.number().int().nonnegative(), low: z.number().int().nonnegative(), moderate: z.number().int().nonnegative(), high: z.number().int().nonnegative(), critical: z.number().int().nonnegative(), total: z.number().int().nonnegative() }) }),
});

export function normalizeAudit(stdout: string, code: number, packages: Record<string, { version?: string; name?: string; dependencies?: Record<string,string>; devDependencies?: Record<string,string>; optionalDependencies?: Record<string,string>; peerDependencies?: Record<string,string> }>, scannerRunId: string) {
  const parsed = report.parse(JSON.parse(stdout));
  const root = packages[''];
  const direct = (name: string) => [root?.dependencies, root?.devDependencies, root?.optionalDependencies, root?.peerDependencies]
    .some(map => map && Object.hasOwn(map, name));
  const summary = parsed.metadata.vulnerabilities;
  const entries = Object.entries(parsed.vulnerabilities);
  if (entries.length !== summary.total || summary.total !== summary.info + summary.low + summary.moderate + summary.high + summary.critical ||
      (code !== 0 && code !== 1) || (code === 0 && summary.total !== 0) || (code === 1 && summary.total === 0)) throw new Error('Inconsistent scanner report');
  const result = new Map<string, typeof findings.$inferInsert>();
  let processed = 0;
  const counts = { info: 0, low: 0, moderate: 0, high: 0, critical: 0 };
  for (const [name, vuln] of entries) {
    if (name !== vuln.name) throw new Error('Invalid scanner report');
    counts[vuln.severity]++;
    const hint = vuln.fixAvailable;
    const target = typeof hint === 'object' ? hint.name : name;
    const npmFix = {
      direct: direct(target) ? target : null,
      available: hint === undefined ? null : hint !== false,
      version: typeof hint === 'object' ? hint.version : null,
      major: typeof hint === 'object' ? hint.isSemVerMajor : null,
    };
    for (const node of vuln.nodes) {
      const pkg = Object.hasOwn(packages, node) ? packages[node] : undefined;
      const expected = node.split('node_modules/').at(-1);
      if (!pkg || !packageVersion.safeParse(pkg.version).success || (pkg.name ?? expected) !== name) throw new Error('Unknown vulnerable package');
      for (const via of vuln.via) {
        if (++processed > 20000) throw new Error('Finding limit exceeded');
        const ruleId = typeof via === 'string' ? `transitive:${via}` : `npm:${via.source}`;
        if (typeof via === 'string' && !Object.hasOwn(parsed.vulnerabilities, via)) throw new Error('Unknown transitive advisory');
        const originalSeverity = typeof via === 'string' ? vuln.severity : via.severity;
        const fingerprint = createHash('sha256').update(JSON.stringify([name, pkg.version, ruleId, node])).digest('hex');
        const identifiers = typeof via === 'string' ? [] : [...new Set(via.cwe ?? [])];
        if (typeof via !== 'string' && via.url && /^https:\/\/github\.com\/advisories\/GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$/.test(via.url)) identifiers.push(via.url.split('/').at(-1)!);
        result.set(fingerprint, {
          id: randomUUID(), scannerRunId, ruleId, fingerprint, category: 'sca', originalSeverity,
          severity: originalSeverity === 'moderate' ? 'medium' : originalSeverity,
          cvssScore: typeof via === 'string' ? null : z.number().min(0).max(10).safeParse(via.cvss?.score).data ?? null,
          cvssVector: typeof via === 'string' ? null : z.string().max(200).regex(/^(?:CVSS:[234]\.\d\/)?(?:[A-Z]{1,4}:[A-Z0-9]{1,6}\/)*[A-Z]{1,4}:[A-Z0-9]{1,6}$/).safeParse(via.cvss?.vectorString).data ?? null,
          title: `Known dependency vulnerability: ${name}`,
          description: typeof via === 'string' ? `npm audit reports a dependency on vulnerable package ${via}.` : `npm audit advisory ${via.source} affects this dependency.`,
          npmFix, packageName: name, packageVersion: pkg.version, identifiers, relativePath: node, confidence: 'scanner-reported',
        });
      }
    }
  }
  if (Object.entries(counts).some(([key, value]) => summary[key as keyof typeof counts] !== value)) throw new Error('Inconsistent severity counts');
  return { findings: [...result.values()], summary };
}
