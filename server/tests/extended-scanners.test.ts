import { describe, expect, it } from 'vitest';
import { readFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { startScanSchema } from '@appsec/shared';
import { normalizeOsv, normalizeTrivy } from '../src/modules/scanners/extended-results.js';
import { localArguments, trivySourceFile } from '../src/modules/scanners/local-runner.js';

const osv = await readFile(new URL('./fixtures/osv.json', import.meta.url), 'utf8');
const trivy = await readFile(new URL('./fixtures/trivy.json', import.meta.url), 'utf8');
const packages = { '': { name: 'audit-target', version: '1.0.0' }, 'node_modules/lodash': { version: '4.17.20' } };
const paths = new Map([['Dockerfile', 3]]);

describe('extended scanner adapters', () => {
  it('requires explicit network consent for OSV, but not static Trivy', () => {
    const projectId = randomUUID();
    expect(startScanSchema.safeParse({ projectId, scanners: ['osv-scanner'] }).success).toBe(false);
    expect(startScanSchema.safeParse({ projectId, scanners: ['osv-scanner'], networkConsent: true }).success).toBe(true);
    expect(startScanSchema.safeParse({ projectId, scanners: ['trivy-config'] }).success).toBe(true);
    expect(startScanSchema.safeParse({ projectId, scanners: ['npm-audit', 'semgrep', 'gitleaks', 'osv-scanner', 'trivy-config'], networkConsent: true }).success).toBe(true);
  });
  it('limits OSV to the isolated npm lock and Trivy to local static config checks', () => {
    const osvArgs = localArguments('osv-scanner', 'scan', '/tmp/fixture');
    expect(osvArgs).toEqual(expect.arrayContaining(['scan', 'source', '--no-resolve', '--no-call-analysis=go', '--all-packages', '--lockfile=/tmp/fixture/package-lock.json']));
    expect(osvArgs).not.toContain('fix');
    const args = localArguments('trivy-config', 'scan', '/tmp/fixture');
    expect(args).toEqual(expect.arrayContaining(['config', '--skip-check-update', '--skip-version-check', '--disable-telemetry', 'dockerfile,kubernetes,cloudformation,azure-arm', '--include-non-failures']));
    expect(args).not.toContain('image');
  });
  it('groups OSV aliases, retains known severity/identifiers and drops arbitrary output text', () => {
    const output = normalizeOsv(osv, 1, '/tmp/fixture', packages, 'run');
    expect(output.summary).toMatchObject({ total: 1, packageVersions: 1 });
    expect(output.findings[0]).toMatchObject({ ruleId: 'osv:GHSA-abcd-efgh-ijkl', packageName: 'lodash', packageVersion: '4.17.20', severity: 'high', originalSeverity: 'HIGH' });
    expect(output.findings[0]).toMatchObject({ cvssScore: null, cvssVector: 'CVSS_V3:CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' });
    expect(output.findings[0]?.identifiers).toEqual(['CVE-2024-12345', 'GHSA-abcd-efgh-ijkl']);
    expect(JSON.stringify(output)).not.toContain('SYNTHETIC_SECRET_MARKER');
    expect(normalizeOsv(osv, 1, '/tmp/fixture', packages, 'other').findings[0]?.fingerprint).toBe(output.findings[0]?.fingerprint);
  });
  it('distinguishes OSV clean coverage from failed, incomplete or malformed scans', () => {
    const clean = JSON.stringify({ results: [{ source: { path: 'package-lock.json', type: 'lockfile' }, packages: [{ package: { name: 'lodash', version: '4.17.20', ecosystem: 'npm' } }] }] });
    expect(normalizeOsv(clean, 0, '/tmp/fixture', packages, 'run').findings).toEqual([]);
    expect(() => normalizeOsv(clean, 0, '/tmp/fixture', { ...packages, 'node_modules/other': { version: '1.0.0' } }, 'run')).toThrow('Incomplete');
    expect(() => normalizeOsv(osv, 0, '/tmp/fixture', packages, 'run')).toThrow('exit status');
    expect(() => normalizeOsv(osv, 127, '/tmp/fixture', packages, 'run')).toThrow('failed');
    expect(() => normalizeOsv(osv.replace('4.17.20', '4.17.21'), 1, '/tmp/fixture', packages, 'run')).toThrow('Unknown');
    expect(() => normalizeOsv('{"results":[]}', 0, '/tmp/fixture', packages, 'run')).toThrow('coverage');
  });
  it('normalizes Trivy failures only, checks location and redacts evidence', () => {
    const output = normalizeTrivy(trivy, 42, '/tmp/fixture', paths, 'run');
    expect(output.summary).toMatchObject({ total: 1, checked: 2, checkedFiles: 1 });
    expect(output.findings[0]).toMatchObject({ category: 'iac', severity: 'high', ruleId: 'DS-0002', relativePath: 'Dockerfile', line: 2, redactedEvidence: '[REDACTED]' });
    expect(JSON.stringify(output)).not.toContain('SYNTHETIC_SECRET_MARKER');
    expect(() => normalizeTrivy(trivy, 0, '/tmp/fixture', paths, 'run')).toThrow('Inconsistent');
    expect(() => normalizeTrivy(trivy.replace('Dockerfile', '../outside'), 42, '/tmp/fixture', paths, 'run')).toThrow('location');
    expect(() => normalizeTrivy(trivy, 1, '/tmp/fixture', paths, 'run')).toThrow('failed');
    expect(() => normalizeTrivy('{"SchemaVersion":2}', 0, '/tmp/fixture', paths, 'run')).toThrow('No supported');
    const clean = JSON.stringify({ SchemaVersion: 2, Results: [{ Target: 'Dockerfile', Type: 'dockerfile', MisconfSummary: { Successes: 1 }, Misconfigurations: [{ ID: 'DS-0002', Severity: 'LOW', Status: 'PASS' }] }] });
    expect(normalizeTrivy(clean, 0, '/tmp/fixture', paths, 'run').findings).toEqual([]);
  });
  it('allows only selected IaC templates and records the expanded static scope', () => {
    for (const path of ['Dockerfile', 'infra/deployment.yaml', 'infra/bucket.template.json', 'infra/azuredeploy.json', 'infra/storage.arm.json']) {
      expect(trivySourceFile(path)).toBe(true);
    }
    for (const path of ['package.json', 'credentials.json', 'trivy.yaml', 'trivy-secret.yml', 'infra/main.tf', 'script.sh']) {
      expect(trivySourceFile(path)).toBe(false);
    }
    const result = JSON.stringify({ SchemaVersion: 2, Results: [
      { Target: 'bucket.template.json', Type: 'cloudformation', MisconfSummary: { Failures: 1 }, Misconfigurations: [{ ID: 'AWS-0086', Severity: 'HIGH', Status: 'FAIL' }] },
      { Target: 'azuredeploy.json', Type: 'azure-arm', MisconfSummary: { Failures: 1, Exceptions: 1 }, Misconfigurations: [
        { ID: 'AZU-0008', Severity: 'HIGH', Status: 'FAIL' },
        { ID: 'AZU-0011', Severity: 'CRITICAL', Status: 'EXCEPTION' },
      ] },
    ] });
    const output = normalizeTrivy(result, 42, '/tmp/fixture', new Map([['bucket.template.json', 1], ['azuredeploy.json', 1]]), 'run');
    expect(output.summary).toMatchObject({ total: 2, checked: 3, checkedFiles: 2, exceptions: 1, adapterRevision: 2 });
    expect(output.findings.map(row => row.relativePath)).toEqual(['bucket.template.json', 'azuredeploy.json']);
    expect(output.findings.some(row => row.ruleId === 'AZU-0011')).toBe(false);
  });

});
