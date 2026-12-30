import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdir, mkdtemp, realpath, rm, symlink, writeFile, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { comparableRuns } from '../src/modules/scans/comparison.js';
import { normalizeSemgrep, normalizeGitleaks } from '../src/modules/scanners/local-results.js';
import { localArguments, localExecutable, localVersion } from '../src/modules/scanners/local-runner.js';
import { sourceSnapshot } from '../src/modules/projects/source-snapshot.js';
import { parseConfig } from '../src/config/index.js';
import { startScanSchema } from '@appsec/shared';
import { openDatabase } from '../src/db/client.js';
import { applyMigrations } from '../src/db/migration.js';
import { projects } from '../src/db/schema/index.js';
import { ScanService } from '../src/modules/scans/service.js';

const semgrep = await readFile(new URL('./fixtures/semgrep.json', import.meta.url), 'utf8');
const gitleaks = await readFile(new URL('./fixtures/gitleaks.json', import.meta.url), 'utf8');
const paths = new Map([['unsafe.js', 2], ['.env', 2]]);
const signal = new AbortController().signal;

describe('local scanner adapters', () => {
  let directory: string;
  let root: string;
  beforeEach(async () => {
    directory = await realpath(await mkdtemp(join(tmpdir(), 'appsec-local-test-')));
    root = join(directory, 'project');
    await mkdir(root);
    await writeFile(join(root, 'unsafe.js'), 'eval(input);\n');
    await writeFile(join(root, '.env'), 'TOKEN=SYNTHETIC_SECRET_MARKER\n');
  });
  afterEach(async () => { await rm(directory, { recursive: true, force: true }); });

  it('uses only fixed local rule files and explicitly redacts Gitleaks reports', () => {
    const sast = localArguments('semgrep', 'scan', directory);
    expect(sast).toEqual(expect.arrayContaining(['--metrics=off', '--disable-version-check', '--oss-only', '--no-git-ignore', '--config', join(directory, 'semgrep.json')]));
    expect(sast).not.toContain('auto');
    const secret = localArguments('gitleaks', 'scan', directory);
    expect(secret).toEqual(expect.arrayContaining(['dir', '--redact=100', '--exit-code=42', '--report-format=template', '--report-path=-', '--max-archive-depth=0']));
    expect(secret).not.toContain('git');
  });
  it('isolates approved regular files, excludes project scanner config and symlinks', async () => {
    await writeFile(join(root, '.gitleaks.toml'), 'untrusted');
    await writeFile(join(root, '.semgrepignore'), 'unsafe.js');
    await mkdir(join(root, 'node_modules'));
    await writeFile(join(root, 'node_modules', 'hidden.js'), 'untrusted');
    await writeFile(join(directory, 'outside.txt'), 'outside');
    await symlink(join(directory, 'outside.txt'), join(root, 'link.txt'));
    const snapshot = await sourceSnapshot(root, [root], join(directory, 'source'), signal);
    expect([...snapshot.paths.keys()].sort()).toEqual(['.env', 'unsafe.js']);
    expect(snapshot.skipped).toBeGreaterThanOrEqual(4);
    await expect(sourceSnapshot(root, [], join(directory, 'other'), signal)).rejects.toThrow('not in the approved');
  });
  it('allows comparison of two successful 12-of-31 reports without counting scope as errors', () => {
    const paths = new Map(Array.from({ length: 31 }, (_, i) => ['fixture' + i + '.js', 2] as const));
    const scanned = [...paths.keys()].slice(0, 12);
    const output = JSON.stringify({ results: [], errors: [], paths: { scanned } });
    const run = { status: 'completed' as const, version: '1.190.0',
      summary: normalizeSemgrep(output, 0, directory, paths, 'run').summary };
    expect(run.summary).toMatchObject({ reportedFiles: 12, unreportedFiles: 19, exceptions: 0 });
    expect(comparableRuns(run, run)).toBe(true);
    expect(comparableRuns(run, { ...run, summary: { exceptions: 19 } })).toBe(false);
  });
  it('distinguishes rule scope from incomplete checks and discards raw report paths', () => {
    const report = JSON.parse(semgrep);
    const files = new Map([['unsafe.js', 3], ['other.js', 1]]);
    const parse = (scanned: string[], skipped: unknown[] = []) => normalizeSemgrep(JSON.stringify({
      ...report, paths: { scanned, skipped },
    }), 0, directory, files, 'run');
    const partial = parse(['source/unsafe.js', 'source/unsafe.js']);
    expect(partial.summary).toMatchObject({ reportedFiles: 1, unreportedFiles: 1, exceptions: 0 });
    const run = { status: 'completed' as const, version: '1.190.0', summary: partial.summary };
    expect(comparableRuns(run, run)).toBe(true);
    const explicit = parse(['source/unsafe.js'], [{ reason: 'parse_error', path: 'PRIVATE_FIXTURE' }]);
    expect(JSON.stringify(explicit)).not.toContain('PRIVATE_FIXTURE');
    expect(comparableRuns(run, { ...run, summary: explicit.summary })).toBe(false);
    expect(parse(['source/unsafe.js'], [{ reason: 'wrong_language' }]).summary).toMatchObject({ exceptions: 0 });
    const empty = normalizeSemgrep(JSON.stringify({ results: [], errors: [], paths: { scanned: [] } }), 0, directory, files, 'run');
    expect(comparableRuns(run, { ...run, summary: empty.summary })).toBe(false);
    expect(JSON.stringify(partial)).not.toContain('PRIVATE_FIXTURE');
    expect(parse(['source/unsafe.js', 'source/other.js']).summary).toMatchObject({ exceptions: 0 });
    expect(() => parse(['source/other.js'])).toThrow();
    expect(() => parse(['../private.js'])).toThrow();
  });
  it('normalizes Semgrep findings, drops untrusted source snippets and deduplicates', () => {
    const result = normalizeSemgrep(semgrep, 0, directory, paths, 'run');
    expect(result.summary).toEqual({ total: 1, duplicates: 1 });
    expect(result.findings[0]).toMatchObject({ category: 'sast', relativePath: 'unsafe.js', line: 1, severity: 'medium' });
    expect(JSON.stringify(result)).not.toContain('SYNTHETIC_SECRET_MARKER');
    expect(JSON.stringify(result)).not.toContain('untrusted report content');
    expect(() => normalizeSemgrep(semgrep, 2, directory, paths, 'run')).toThrow();
    expect(() => normalizeSemgrep(semgrep.replace('source/unsafe.js', '../outside.js'), 0, directory, paths, 'run')).toThrow();
    expect(() => normalizeSemgrep('{"results":[],"errors":[{}]}', 0, directory, paths, 'run')).toThrow();
  });
  it('discards all Gitleaks secret data even if scanner redaction fails', () => {
    const result = normalizeGitleaks(gitleaks, 42, directory, paths, 'run');
    expect(result.summary).toEqual({ total: 1, duplicates: 1 });
    expect(result.findings[0]).toMatchObject({ category: 'secret', relativePath: '.env', line: 1, redactedEvidence: '[REDACTED]' });
    expect(JSON.stringify(result)).not.toContain('SYNTHETIC_SECRET_MARKER');
    expect(normalizeGitleaks('[]', 0, directory, paths, 'run').findings).toEqual([]);
    expect(() => normalizeGitleaks(gitleaks, 0, directory, paths, 'run')).toThrow();
    expect(() => normalizeGitleaks('[]', 42, directory, paths, 'run')).toThrow();
    expect(() => normalizeGitleaks('bad-json', 0, directory, paths, 'run')).toThrow();
    expect(() => normalizeGitleaks(gitleaks.replace('source/.env', '/etc/passwd'), 42, directory, paths, 'run')).toThrow();
  });
  it('requires network consent only for npm audit, rejects unknown and duplicate scanners', () => {
    const projectId = randomUUID();
    expect(startScanSchema.safeParse({ projectId, scanners: ['semgrep', 'gitleaks'] }).success).toBe(true);
    expect(startScanSchema.safeParse({ projectId, scanners: ['npm-audit'], networkConsent: false }).success).toBe(false);
    expect(startScanSchema.safeParse({ projectId, scanners: ['gitleaks', 'gitleaks'] }).success).toBe(false);
    expect(startScanSchema.safeParse({ projectId, scanners: ['shell'] }).success).toBe(false);
  });
  it('fails unavailable or unapproved scanner versions without scanning', async () => {
    await expect(localExecutable('semgrep', parseConfig({ SEMGREP_CLI_PATH: join(directory, 'missing') }))).rejects.toThrow('not installed');
    const fake = join(directory, 'gitleaks');
    await writeFile(fake, '#!/bin/sh\nprintf "8.30.0\\n"\n', { mode: 0o700 });
    await expect(localVersion('gitleaks', parseConfig({ GITLEAKS_CLI_PATH: fake }), directory, signal)).rejects.toThrow('GITLEAKS_VERSION');
  });
  it('persists successful scanner results when another scanner fails', async () => {
    const database = openDatabase(':memory:');
    applyMigrations(database);
    const projectId = randomUUID();
    const now = new Date().toISOString();
    database.db.insert(projects).values({ id: projectId, name: 'fixture', sourceType: 'local', sourceReference: root, createdAt: now, updatedAt: now }).run();
    const service = new ScanService(database, parseConfig({ APPROVED_PROJECT_ROOTS: JSON.stringify([root]) }), undefined,
      async (id, _root, _config, runId, _signal, version) => {
        version('8.30.1');
        if (id === 'semgrep') throw new Error('Untrusted scanner output SYNTHETIC_SECRET_MARKER');
        const result = normalizeGitleaks(gitleaks, 42, directory, paths, runId);
        return { ...result, summary: { ...result.summary, snapshotFiles: 2, skippedEntries: 0 } };
      });
    try {
      const id = await service.start(projectId, ['semgrep', 'gitleaks']);
      await vi.waitFor(() => expect(service.get(id).status).toBe('failed'));
      expect(service.get(id).runs.map(run => run.status)).toEqual(['failed', 'completed']);
      expect(service.findings(id)).toHaveLength(1);
      expect(JSON.stringify(service.get(id))).not.toContain('SYNTHETIC_SECRET_MARKER');
      expect(JSON.stringify(service.findings(id))).not.toContain('SYNTHETIC_SECRET_MARKER');
    } finally { await service.shutdown(); database.close(); }
  });
});
