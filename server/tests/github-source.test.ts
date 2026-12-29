import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdir, mkdtemp, realpath, readFile, writeFile, rm, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { randomUUID } from 'node:crypto';
import { migrate } from 'drizzle-orm/better-sqlite3/migrator';
import { parseConfig } from '../src/config/index.js';
import { approvedRepository, gitArguments, gitEnvironment, runGit, withGitHubSource } from '../src/modules/projects/github.js';
import type { GitExecutor } from '../src/modules/projects/github.js';
import { openDatabase } from '../src/db/client.js';
import { applyMigrations } from '../src/db/migration.js';
import { projects } from '../src/db/schema/index.js';
import { ScanService } from '../src/modules/scans/service.js';
import { withScanSource } from '../src/modules/projects/source-manager.js';
import { createApp } from '../src/app.js';
import pino from 'pino';
import { request } from 'node:http';

const exec = promisify(execFile);
const signal = new AbortController().signal;
const repo = 'example/authorized';

describe('GitHub source manager', () => {
  let directory: string;
  beforeEach(async () => { directory = await realpath(await mkdtemp(join(tmpdir(), 'appsec-github-test-'))); });
  afterEach(async () => { await rm(directory, { recursive: true, force: true }); });
  const config = parseConfig({ APPROVED_GITHUB_REPOS: '["Example/Authorized"]' });

  it('requires exact approved owner/repo references and safe branch syntax', () => {
    expect(approvedRepository('EXAMPLE/Authorized', 'feature/test-1', config)).toEqual({ repository: repo, branch: 'feature/test-1' });
    for (const invalid of ['example/other', 'https://github.com/example/authorized', 'example/authorized.git', 'example/../authorized', 'example@attacker/authorized']) {
      expect(() => approvedRepository(invalid, 'main', config)).toThrow('not in the approved');
    }
    for (const branch of ['--upload-pack=bad', '../main', 'main:refs/heads/other', 'main~1', 'main..other', 'main.lock', 'main//test', '@{1}']) {
      expect(() => approvedRepository(repo, branch, config)).toThrow('Invalid GitHub branch');
    }
  });
  it('constructs fixed HTTPS arguments, explicit branch ref and server-only credentials', () => {
    const token = 'SYNTHETIC_TOKEN';
    const context = { directory, checkout: join(directory, 'checkout'), repository: repo, branch: 'feature/test', token };
    const args = gitArguments('fetch', context);
    expect(args).toEqual(expect.arrayContaining(['--depth=1', '--no-tags', '--no-recurse-submodules', 'http.followRedirects=false', 'credential.helper=', 'https://github.com/example/authorized.git', 'refs/heads/feature/test:refs/remotes/origin/selected']));
    expect(args.join(' ')).not.toContain(token);
    expect(gitEnvironment(directory, token)).toMatchObject({ GIT_ALLOW_PROTOCOL: 'https', GIT_TERMINAL_PROMPT: '0', GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_KEY_0: 'http.https://github.com/.extraHeader' });
    expect(gitEnvironment(directory)).not.toHaveProperty('GIT_CONFIG_VALUE_0');
    expect(() => gitArguments('checkout', { ...context, revision: '--bad' })).toThrow('Invalid Git commit');
  });
  it('fetches a real offline fixture branch, verifies exact commit and cleans checkout', async () => {
    const fixture = join(directory, 'fixture');
    await mkdir(fixture);
    const env = gitEnvironment(directory);
    await exec('/usr/bin/git', ['init', '--quiet', '-b', 'main'], { cwd: fixture, env });
    await writeFile(join(fixture, 'source.js'), 'const main = true;\n');
    await exec('/usr/bin/git', ['add', 'source.js'], { cwd: fixture, env });
    const commit = ['-c', 'user.name=Fixture', '-c', 'user.email=fixture@example.invalid', 'commit', '-qm'];
    await exec('/usr/bin/git', [...commit, 'main fixture'], { cwd: fixture, env });
    await exec('/usr/bin/git', ['checkout', '-qb', 'feature/test'], { cwd: fixture, env });
    await writeFile(join(fixture, 'source.js'), 'const feature = true;\n');
    await exec('/usr/bin/git', ['add', 'source.js'], { cwd: fixture, env });
    await exec('/usr/bin/git', [...commit, 'feature fixture'], { cwd: fixture, env });
    const sha = (await exec('/usr/bin/git', ['rev-parse', 'HEAD'], { cwd: fixture, env })).stdout.trim();
    const execute: GitExecutor = async (operation, context, abortSignal) => {
      if (operation !== 'fetch') return runGit(operation, context, abortSignal);
      // Offline fixture transport only. Production runGit permits HTTPS to GitHub exclusively.
      const args = gitArguments(operation, context);
      const urlIndex = args.indexOf('https://github.com/example/authorized.git');
      args[urlIndex] = `file://${fixture}`;
      await exec('/usr/bin/git', ['-c', 'protocol.file.allow=always', ...args], { cwd: context.checkout, env: { ...gitEnvironment(context.directory), GIT_ALLOW_PROTOCOL: 'file' } });
      return '';
    };
    let checkout = '';
    await withGitHubSource(repo, 'feature/test', config, signal, async (root, revision) => {
      checkout = root;
      expect(root).not.toBe(fixture);
      expect(revision).toBe(sha);
      expect(await readFile(join(root, 'source.js'), 'utf8')).toContain('feature = true');
    }, execute);
    await expect(stat(checkout)).rejects.toMatchObject({ code: 'ENOENT' });
  });
  it('rejects invalid revision and cleans failed or cancelled checkout before scanning', async () => {
    let workspace = '';
    const use = vi.fn();
    const invalid: GitExecutor = async (operation, context) => {
      workspace = context.directory;
      if (operation === 'revision') return 'invalid';
      return '';
    };
    await expect(withGitHubSource(repo, 'main', config, signal, use, invalid)).rejects.toThrow('Invalid Git commit');
    expect(use).not.toHaveBeenCalled();
    await expect(stat(workspace)).rejects.toMatchObject({ code: 'ENOENT' });
    const controller = new AbortController();
    const cancelled: GitExecutor = async (operation, context) => {
      workspace = context.directory;
      if (operation === 'fetch') { controller.abort(); throw new Error('cancelled'); }
      return '';
    };
    await expect(withGitHubSource(repo, 'main', config, controller.signal, use, cancelled)).rejects.toThrow('cancelled');
    await expect(stat(workspace)).rejects.toMatchObject({ code: 'ENOENT' });
  });
  it('requires separate clone consent and persists the exact revision with scan provenance', async () => {
    const database = openDatabase(':memory:');
    applyMigrations(database);
    const projectId = randomUUID();
    const now = new Date().toISOString();
    database.db.insert(projects).values({ id: projectId, name: 'remote', sourceType: 'github', sourceReference: repo, defaultBranch: 'main', createdAt: now, updatedAt: now }).run();
    const sha = 'a'.repeat(40);
    const source: typeof withScanSource = async (_project, _config, branch, _signal, use) => {
      expect(branch).toBe('feature/test');
      return use(directory, sha);
    };
    const service = new ScanService(database, config, undefined, async (_id, root, scoped, _runId, _signal, version) => {
      expect(root).toBe(directory);
      expect(scoped.approvedRoots).toEqual([directory]);
      version('1.190.0');
      return { findings: [], summary: { total: 0, duplicates: 0, snapshotFiles: 1, skippedEntries: 0 } };
    }, source);
    try {
      await expect(service.start(projectId, ['semgrep'])).rejects.toThrow('explicit consent');
      const id = await service.start(projectId, ['semgrep'], 'feature/test', true);
      await vi.waitFor(() => expect(service.get(id).status).toBe('completed'));
      expect(service.get(id)).toMatchObject({ sourceBranch: 'feature/test', sourceRevision: sha, sourceError: null });
      expect(service.get(id).runs[0]?.status).toBe('completed');
      const retry = (branch: string, consent: boolean, tools: ['semgrep'] | ['npm-audit'], networkConsent = false) =>
        service.start(projectId, tools, branch, consent, false, false, undefined, undefined, { baselineId: id, networkConsent });
      await expect(retry('feature/test', false, ['semgrep'])).rejects.toThrow('explicit consent');
      await expect(retry('main', true, ['semgrep'])).rejects.toThrow('same asset');
      await expect(retry('feature/test', true, ['npm-audit'])).rejects.toThrow('fresh consent');
      await expect(retry('feature/test', true, ['npm-audit'], true)).rejects.toThrow('same asset');
      await expect(service.start(projectId, ['semgrep'], 'feature/test', true, false, false, undefined, undefined,
        { baselineId: randomUUID(), networkConsent: false })).rejects.toThrow('same asset');
      expect(service.list()).toHaveLength(1);
      const other = randomUUID();
      database.db.insert(projects).values({ id: other, name: 'other', sourceType: 'github', sourceReference: 'other/sample',
        defaultBranch: 'main', createdAt: now, updatedAt: now }).run();
      const scope = { baselineId: id, networkConsent: false };
      await expect(service.start(other, ['semgrep'], 'feature/test', true, false, false, undefined, undefined, scope)).rejects.toThrow('approved');
      expect(service.list()).toHaveLength(1);
      const retest = await retry('feature/test', true, ['semgrep']);
      await vi.waitFor(() => expect(service.get(retest).status).toBe('completed'));
      expect(service.get(retest)).toMatchObject({ retestOf: id, projectId, sourceBranch: 'feature/test', selectedScanners: ['semgrep'] });
    } finally { await service.shutdown(); database.close(); }
  });
  it('rejects unauthorized GitHub registration and requires consent at the authenticated API', async () => {
    const database = openDatabase(':memory:');
    applyMigrations(database);
    const source: typeof withScanSource = async () => { throw new Error('simulated clone failure'); };
    const service = new ScanService(database, config, undefined, undefined, source);
    const server = createApp(config, database, pino({ enabled: false }), service).listen(0, '127.0.0.1');
    try {
      await new Promise<void>((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Missing test address');
      const call = (path: string, method: string, headers: Record<string, string>, payload?: unknown) => new Promise<{ status: number; body: Record<string, unknown> }>((resolve, reject) => {
        const body = payload === undefined ? undefined : JSON.stringify(payload);
        const req = request({ hostname: '127.0.0.1', port: address.port, path, method, headers: { Host: '127.0.0.1:4317', ...headers, ...(body ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } : {}) } }, res => {
          let text = ''; res.setEncoding('utf8'); res.on('data', chunk => { text += chunk; }); res.on('end', () => resolve({ status: res.statusCode ?? 500, body: JSON.parse(text) }));
        });
        req.on('error', reject); req.end(body);
      });
      const session = await call('/api/session', 'GET', { 'X-AppSec-Client': '1' });
      const headers = { Authorization: `Bearer ${(session.body.data as { token: string }).token}`, Origin: 'http://127.0.0.1:5173' };
      const registration = { name: 'Git fixture', sourceType: 'github', repository: repo, branch: 'main', authorized: true };
      expect((await call('/api/projects', 'POST', headers, { ...registration, repository: 'other/repository' })).status).toBe(403);
      expect((await call('/api/projects', 'POST', headers, { ...registration, authorized: false })).status).toBe(400);
      const registered = await call('/api/projects', 'POST', headers, registration);
      expect(registered.status).toBe(201);
      const projectId = (registered.body.data as { id: string }).id;
      expect((await call('/api/scans', 'POST', headers, { projectId, scanners: ['gitleaks'] })).status).toBe(403);
      const started = await call('/api/scans', 'POST', headers, { projectId, scanners: ['gitleaks'], githubConsent: true, branch: 'feature/test' });
      expect(started.status).toBe(202);
      const id = (started.body.data as { id: string }).id;
      await vi.waitFor(() => expect(service.get(id).status).toBe('failed'));
      expect(service.get(id)).toMatchObject({ sourceBranch: 'feature/test', sourceRevision: null, sourceError: 'Source preparation or cleanup failed' });
      expect(service.findings(id)).toEqual([]);
    } finally {
      await service.shutdown();
      if (server.listening) await new Promise<void>(resolve => server.close(() => resolve()));
      database.close();
    }
  });
  it('migrates existing local project history with foreign keys intact', async () => {
    const database = openDatabase(':memory:');
    try {
      const first = new URL('../src/db/migrations/0000_sloppy_hannibal_king.sql', import.meta.url);
      const journal = JSON.parse(await readFile(new URL('../src/db/migrations/meta/_journal.json', import.meta.url), 'utf8'));
      const migrationFolder = join(directory, 'old');
      await mkdir(join(migrationFolder, 'meta'), { recursive: true });
      await writeFile(join(migrationFolder, '0000_sloppy_hannibal_king.sql'), await readFile(first));
      await writeFile(join(migrationFolder, 'meta', '_journal.json'), JSON.stringify({ ...journal, entries: [journal.entries[0]] }));
      migrate(database.db, { migrationsFolder: migrationFolder });
      database.sqlite.exec("insert into projects(id,name,source_type,source_reference,created_at,updated_at) values('p','old','local','/tmp/old','now','now'); insert into scans(id,project_id,mode,status,selected_scanners,created_at) values('s','p','static','completed','[]','now');");
      applyMigrations(database);
      expect(database.sqlite.prepare('select source_type, default_branch from projects where id = ?').get('p')).toEqual({ source_type: 'local', default_branch: null });
      expect(database.sqlite.prepare('select project_id, source_branch from scans where id = ?').get('s')).toEqual({ project_id: 'p', source_branch: null });
      expect(database.sqlite.pragma('foreign_key_check')).toEqual([]);
      expect(database.sqlite.pragma('foreign_keys', { simple: true })).toBe(1);
      applyMigrations(database);
    } finally { database.close(); }
  });
});
