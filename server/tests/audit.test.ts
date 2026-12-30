import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { mkdtemp, mkdir, writeFile, rm, realpath, symlink, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID } from 'node:crypto';
import { openDatabase } from '../src/db/client.js';
import type { AppDatabase } from '../src/db/client.js';
import { applyMigrations } from '../src/db/migration.js';
import { parseConfig } from '../src/config/index.js';
import { projects } from '../src/db/schema/index.js';
import { approvedProject, projectSnapshot } from '../src/modules/projects/source.js';
import { captureDependencies, cyclonedx, inventoryHistory, readInventory } from '../src/modules/projects/dependencies.js';
import { dependencySnapshotSchema } from '@appsec/shared';
import { normalizeAudit } from '../src/modules/scanners/npm-audit.js';
import { ScanService } from '../src/modules/scans/service.js';
import { executeNpm, inWorkspace, trustedCli } from '../src/modules/scanners/runner.js';
import { createApp } from '../src/app.js';
import pino from 'pino';

const fixture = await readFile(new URL('./fixtures/npm-audit.json', import.meta.url), 'utf8');
const packages = { 'node_modules/lodash': { version: '4.17.20' } };
describe('npm update candidates', () => {
  function hint(value: unknown, declared = true) {
    const report = JSON.parse(fixture);
    report.vulnerabilities.lodash.fixAvailable = value;
    const root = declared ? { dependencies: { lodash: '^4.0.0' } } : {};
    return normalizeAudit(JSON.stringify(report), 1, { ...packages, '': root }, 'run').findings[0]?.npmFix;
  }
  it('only treats manifest declarations as direct dependencies', () => {
    const target = { name: 'lodash', version: '5.0.0', isSemVerMajor: true };
    expect(hint(target)).toEqual({ direct:'lodash', available:true, version:'5.0.0', major:true });
    expect(hint(target,false)?.direct).toBeNull();
    expect(hint(false)?.available).toBe(false);
    expect(hint(true)).toMatchObject({available:true,version:null});
    expect(hint({...target,version:'file:../outside'})).toMatchObject({available:null,version:null});
  });
});

const manifest = { name: 'fixture', version: '1.0.0', dependencies: { lodash: '4.17.20' }, scripts: { preaudit: 'exit 2' } };
const lock = { name: 'fixture', lockfileVersion: 3, packages: { '': manifest, ...packages } };

describe('isolated npm audit', () => {
  let directory: string;
  let root: string;
  let database: AppDatabase;
  let service: ScanService;
  let projectId: string;
  beforeEach(async () => {
    directory = await realpath(await mkdtemp(join(tmpdir(), 'appsec-fixture-')));
    root = join(directory, 'project');
    await mkdir(root);
    await writeFile(join(root, 'package.json'), JSON.stringify(manifest));
    await writeFile(join(root, 'package-lock.json'), JSON.stringify(lock));
    database = openDatabase(':memory:');
    applyMigrations(database);
    projectId = randomUUID();
    const now = new Date().toISOString();
    database.db.insert(projects).values({ id: projectId, name: 'Fixture', sourceType: 'local', sourceReference: root, createdAt: now, updatedAt: now }).run();
    service = new ScanService(database, parseConfig({ APPROVED_PROJECT_ROOTS: JSON.stringify([root]) }), async (_root, _roots, _cli, _signal, version) => {
      version('10.9.8');
      const snapshot = await projectSnapshot(root, [root]);
      return { stdout: fixture, code: 1, packages: snapshot.lock.packages, licenses: snapshot.licenses };
    });
  });
  afterEach(async () => {
    await service.shutdown();
    database.close();
    await rm(directory, { recursive: true, force: true });
  });

  it('rejects unauthorized paths, traversal, and symlink targets', async () => {
    await expect(approvedProject(directory, [root])).rejects.toThrow('not in the approved');
    await expect(approvedProject(root + '/../project', [root])).rejects.toThrow('canonical');
    const link = join(directory, 'link');
    await symlink(root, link);
    await expect(approvedProject(link, [link])).rejects.toThrow('symlink');
    await rm(join(root, 'package-lock.json'));
    await symlink(join(root, 'package.json'), join(root, 'package-lock.json'));
    await expect(projectSnapshot(root, [root])).rejects.toThrow('lockfile');
  });
  it('strips scripts, configuration and source URLs from the snapshot', async () => {
    await writeFile(join(root, '.npmrc'), 'registry=https://attacker.invalid/\n');
    const snapshot = await projectSnapshot(root, [root]);
    expect(snapshot.manifest).not.toHaveProperty('scripts');
    expect(snapshot.lock.packages['']).not.toHaveProperty('scripts');
    expect(JSON.stringify(snapshot)).not.toContain('attacker.invalid');
    expect(JSON.stringify(snapshot)).not.toContain('fixture');
  });
  it('rejects unsupported dependency URLs and mismatched lockfiles', async () => {
    await writeFile(join(root, 'package.json'), JSON.stringify({ ...manifest, dependencies: { lodash: 'https://attacker.invalid/pkg' } }));
    await expect(projectSnapshot(root, [root])).rejects.toThrow('lockfile');
    await writeFile(join(root, 'package.json'), JSON.stringify({ ...manifest, dependencies: { lodash: '4.17.21' } }));
    await expect(projectSnapshot(root, [root])).rejects.toThrow('lockfile');
  });
  it('accepts registry aliases, including scoped aliases, but rejects external alias targets', async () => {
    const aliasManifest = { ...manifest, dependencies: {
      lodash: '4.17.20',
      'string-width-cjs': 'npm:string-width@^4.2.0',
      'scoped-alias': 'npm:@example/package@~1.2.3',
    } };
    const aliasLock = { ...lock, packages: {
      ...lock.packages,
      '': aliasManifest,
      'node_modules/string-width-cjs': { name: 'string-width', version: '4.2.3' },
      'node_modules/scoped-alias': { name: '@example/package', version: '1.2.3' },
    } };
    await writeFile(join(root, 'package.json'), JSON.stringify(aliasManifest));
    await writeFile(join(root, 'package-lock.json'), JSON.stringify(aliasLock));
    const snapshot = await projectSnapshot(root, [root]);
    expect(snapshot.manifest.dependencies?.['string-width-cjs']).toBe('npm:string-width@^4.2.0');
    expect(snapshot.manifest.dependencies?.['scoped-alias']).toBe('npm:@example/package@~1.2.3');
    expect(snapshot.lock.packages['node_modules/string-width-cjs']?.name).toBe('string-width');
    for (const invalid of ['npm:https://attacker.invalid/pkg@1.2.3', 'npm:lodash@file:../project', 'npm:lodash@https://attacker.invalid/pkg']) {
      await writeFile(join(root, 'package.json'), JSON.stringify({ ...aliasManifest, dependencies: { lodash: invalid } }));
      await expect(projectSnapshot(root, [root])).rejects.toThrow('lockfile');
    }
  });
  it('uses fixed CLI arguments, a clean environment and terminates on cancellation', async () => {
    const cli = join(directory, 'npm-cli.js');
    await writeFile(cli, 'if (process.argv.includes("--version")) console.log("10.9.8"); else if (process.argv.includes("audit")) { console.log(JSON.stringify({ args: process.argv.slice(2), env: Object.keys(process.env) })); }');
    await inWorkspace(async workspace => {
      const path = await trustedCli(cli);
      const result = await executeNpm(path, 'audit', workspace, new AbortController().signal);
      const output = JSON.parse(result.stdout);
      expect(output.args).toEqual(expect.arrayContaining(['audit', '--json', '--ignore-scripts', '--package-lock-only', '--registry=https://registry.npmjs.org/']));
      expect(output.args).not.toContain('fix');
      expect(output.env).not.toContain('NODE_OPTIONS');
      expect(output.env).not.toContain('NPM_TOKEN');
      expect((await executeNpm(path, 'version', workspace, new AbortController().signal)).stdout.trim()).toBe('10.9.8');
      await writeFile(cli, 'setInterval(() => {}, 100);');
      const controller = new AbortController();
      const running = executeNpm(path, 'audit', workspace, controller.signal);
      controller.abort();
      await expect(running).rejects.toThrow('Scan cancelled');
    });
  });
  it('normalizes fixture findings and rejects errors and inconsistent exit codes', () => {
    const result = normalizeAudit(fixture, 1, packages, 'run');
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ packageName: 'lodash', packageVersion: '4.17.20', severity: 'high', ruleId: 'npm:12345' });
    expect(result.findings[0]?.description).not.toContain('Synthetic offline advisory');
    const withCvss = JSON.parse(fixture);
    withCvss.vulnerabilities.lodash.via[0].cvss = { score: 8.1, vectorString: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H' };
    expect(normalizeAudit(JSON.stringify(withCvss), 1, packages, 'run').findings[0]).toMatchObject({ cvssScore: 8.1, cvssVector: withCvss.vulnerabilities.lodash.via[0].cvss.vectorString });
    withCvss.vulnerabilities.lodash.via[0].cvss = { score: 100, vectorString: 'synthetic-server-key' };
    expect(normalizeAudit(JSON.stringify(withCvss), 1, packages, 'run').findings[0]).toMatchObject({ cvssScore: null, cvssVector: null });
    expect(normalizeAudit(fixture, 1, packages, 'other').findings[0]?.fingerprint).toBe(result.findings[0]?.fingerprint);
    expect(() => normalizeAudit(fixture, 0, packages, 'run')).toThrow();
    expect(() => normalizeAudit('{"error":{"summary":"secret"}}', 1, packages, 'run')).toThrow();
    expect(() => normalizeAudit(fixture, 1, {}, 'run')).toThrow();
  });
  it('keeps license declarations separate from the audit workspace', async () => {
    const input={...lock,packages:{...lock.packages,'node_modules/lodash':{version:'4.17.20',license:'MIT'}}};
    await writeFile(join(root,'package-lock.json'),JSON.stringify(input));
    const snapshot=await projectSnapshot(root,[root]);
    expect(snapshot.licenses.get('node_modules/lodash')).toBe('MIT');
    expect(snapshot.lock.packages['node_modules/lodash']).not.toHaveProperty('license');
  });
  it('exports only a single supported declaration for the exact locked version',async()=>{
    await writeFile(join(root,'package-lock.json'),JSON.stringify({
      ...lock,packages:{...lock.packages,'node_modules/lodash':{version:'4.17.20',license:'MIT'}},
    }));
    const scanId=await service.start(projectId);
    await vi.waitFor(()=>expect(service.get(scanId).status).toBe('completed'));
    const snapshot=readInventory(database,projectId,scanId);
    expect(snapshot.components[0]).toMatchObject({direct:true,missing:false,licenses:['MIT']});
    expect(cyclonedx(snapshot).components[0]).toMatchObject({
      purl:'pkg:npm/lodash@4.17.20',licenses:[{license:{id:'MIT'}}],
    });
    expect(snapshot.components[0]?.matches[0]?.id).toBe(service.findings(scanId)[0]?.id);
  });
  it('merges npm aliases by actual identity and omits unsafe license metadata from CycloneDX',()=>{
    const config=parseConfig({ APPROVED_PROJECT_ROOTS: JSON.stringify([root]) });
    const module={name:'@org/lib',version:'1.2.3'};
    const input={'':{devDependencies:{alias:'npm:@org/lib@1.2.3'}},
      'node_modules/alias':module,'node_modules/x/node_modules/lib':module,
      'node_modules/other':{version:'2.0.0'},'node_modules/ghp_abcdefgh123456':{version:'3.0.0'}};
    const licenses=new Map([['node_modules/alias','MIT'],['node_modules/x/node_modules/lib','ISC'],
      ['node_modules/other','https://private.invalid/key']]);
    const snapshot=captureDependencies(randomUUID(),input,licenses,[],config);
    expect(snapshot.omitted).toBe(1);
    expect(snapshot.components).toHaveLength(2);
    expect(snapshot.components.find(row=>row.direct)).toMatchObject({name:'@org/lib',instances:2,licenses:['MIT','ISC']});
    expect(snapshot.components.find(row=>!row.direct)).toMatchObject({unrecognized:true,licenses:[]});
    const bom=cyclonedx(snapshot);
    expect(bom.components.find(row=>'group' in row && row.group==='@org')).toMatchObject({name:'lib',purl:'pkg:npm/%40org/lib@1.2.3'});
    expect(JSON.stringify(bom)).not.toMatch(/private.invalid|ghp_|node_modules|licenses/);
  });
  it('persists actual normalized fixture results and run provenance', async () => {
    const id = await service.start(projectId);
    await vi.waitFor(() => expect(service.get(id).status).toBe('completed'));
    expect(service.get(id).runs[0]).toMatchObject({ version: '10.9.8', status: 'completed' });
    expect(service.findings(id)).toHaveLength(1);
    const config=parseConfig({ APPROVED_PROJECT_ROOTS: JSON.stringify([root]) });
    expect(inventoryHistory(database,projectId,config)).toMatchObject([{scanId:id,captured:true}]);
    const snapshot=dependencySnapshotSchema.parse(readInventory(database,projectId,id));
    expect(snapshot.components[0]).toMatchObject({direct:true,missing:true,licenses:[]});
    expect(snapshot.components[0]?.matches[0]?.id).toBe(service.findings(id)[0]?.id);
    expect(()=>readInventory(database,randomUUID(),id)).toThrow();
    service.remove(id);
    expect(()=>readInventory(database,projectId,id)).toThrow();
  });
  it('distinguishes malformed output from a successful clean scan', async () => {
    service = new ScanService(database, parseConfig({ APPROVED_PROJECT_ROOTS: JSON.stringify([root]) }), async () => ({ stdout: 'malformed', code: 1, packages }));
    const id = await service.start(projectId);
    await vi.waitFor(() => expect(service.get(id).status).toBe('failed'));
    expect(service.findings(id)).toEqual([]);
    expect(()=>readInventory(database,projectId,id)).toThrow();
    expect(service.get(id).runs[0]?.safeError).toContain('Scanner failed');
  });
  it('cancels a queued and a running job without persisting findings', async () => {
    service = new ScanService(database, parseConfig({ APPROVED_PROJECT_ROOTS: JSON.stringify([root]) }), async (_root, _roots, _cli, signal) =>
      new Promise((_resolve, reject) => signal.addEventListener('abort', () => reject(new Error('Cancelled')), { once: true })));
    const first = await service.start(projectId);
    const second = await service.start(projectId);
    expect(service.get(second).status).toBe('queued');
    service.cancel(second);
    service.cancel(first);
    await vi.waitFor(() => expect(service.get(first).status).toBe('cancelled'));
    expect(service.get(second).status).toBe('cancelled');
    expect(service.findings(first)).toEqual([]);
  });
  it('enforces session, explicit consent and streams a completed scan', async () => {
    const config = parseConfig({ APPROVED_PROJECT_ROOTS: JSON.stringify([root]), PORT: '4317' });
    const server = createApp(config, database, pino({ enabled: false }), service).listen(0, '127.0.0.1');
    try {
      await new Promise<void>((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Missing address');
      // Use the real bound port for Host validation by constructing the app with its actual host.
      // The HTTP client explicitly supplies the allowed Host as a raw header.
      const { request } = await import('node:http');
      const call = (path: string, method = 'GET', headers: Record<string, string> = {}, body?: string) =>
        new Promise<{ status: number; text: string }>((resolve, reject) => {
          const req = request({ hostname: '127.0.0.1', port: address.port, path, method, headers: { Host: '127.0.0.1:4317', ...headers, ...(body ? { 'Content-Type': 'application/json', 'Content-Length': Buffer.byteLength(body) } : {}) } }, res => {
            let text = ''; res.setEncoding('utf8'); res.on('data', chunk => { text += chunk; }); res.on('end', () => resolve({ status: res.statusCode ?? 500, text }));
          });
          req.on('error', reject); req.end(body);
        });
      expect((await call('/api/projects')).status).toBe(401);
      expect((await call('/api/session')).status).toBe(403);
      const session = await call('/api/session', 'GET', { 'X-AppSec-Client': '1' });
      const headers = { Authorization: `Bearer ${JSON.parse(session.text).data.token}`, Origin: 'http://127.0.0.1:5173' };
      expect((await call('/api/scans', 'POST', headers, JSON.stringify({ projectId }))).status).toBe(400);
      expect((await call('/api/projects', 'POST', headers, JSON.stringify({ name: 'Unauthorized', path: directory, authorized: true }))).status).toBe(403);
      const started = await call('/api/scans', 'POST', headers, JSON.stringify({ projectId, networkConsent: true }));
      expect(started.status).toBe(202);
      const id = JSON.parse(started.text).data.id;
      const stream = await call(`/api/scans/${id}/events`, 'GET', headers);
      expect(stream.text).toContain('"status":"completed"');
      const results = await call(`/api/scans/${id}/findings`, 'GET', headers);
      expect(JSON.parse(results.text).data).toHaveLength(1);
      const network='/api/projects/'+projectId+'/network';
      const metrics={hosts:['app.example','static.example'],primary:0,ignored:0,
        rows:[[0,'GET',200,54,1024],[1,'POST',401,null,null]]};
      const save=(value:unknown)=>call(network,'POST',headers,JSON.stringify(value));
      expect((await call(network,'GET')).status).toBe(401);
      expect((await call(network,'POST',{},JSON.stringify(metrics))).status).toBe(403);
      const originOnly={Origin:headers.Origin};
      expect((await call(network,'POST',originOnly,JSON.stringify(metrics))).status).toBe(401);
      expect((await save({...metrics,raw:'PRIVATE_FIXTURE'})).status).toBe(400);
      expect((await save({...metrics,hosts:['app.example?token=PRIVATE_FIXTURE','static.example']})).status).toBe(400);
      expect((await save({...metrics,rows:[[0,'POST',200,1,1,'PRIVATE_FIXTURE']]})).status).toBe(400);
      expect((await save({...metrics,rows:Array.from({length:5001},()=>metrics.rows[0])})).status).toBe(400);
      const large = await save({...metrics,rows:Array.from({length:5000},(_,i)=>metrics.rows[i%2])});
      expect(large.status).toBe(201);
      expect((await call(network+'/'+JSON.parse(large.text).data.id,'DELETE',headers)).status).toBe(200);
      const saved=await save(metrics);
      expect(saved.status).toBe(201);
      const ref=JSON.parse(saved.text).data;
      expect(ref).toMatchObject({primaryHost:'app.example',requests:2});
      const resource=network+'/'+ref.id;
      expect(JSON.parse((await call(resource,'GET',headers)).text).data).toEqual(metrics);
      expect(JSON.parse((await call(network,'GET',headers)).text).data).toEqual([ref]);
      expect((await call('/api/projects/'+randomUUID()+'/network/'+ref.id,'GET',headers)).status).toBe(403);
      expect((await call(resource,'DELETE',originOnly)).status).toBe(401);
      expect((await call(resource,'DELETE',headers)).status).toBe(200);
      expect((await call(resource,'GET',headers)).status).toBe(404);
      const path='/api/projects/'+projectId+'/dependencies/'+id;
      expect((await call(path,'GET',{})).status).toBe(401);
      const inventory=await call(path,'GET',headers);
      expect(inventory.status).toBe(200);
      dependencySnapshotSchema.parse(JSON.parse(inventory.text).data);
      const exportFile=await call(path+'?format=cyclonedx','GET',headers);
      expect(JSON.parse(exportFile.text)).toMatchObject({bomFormat:'CycloneDX',specVersion:'1.6',version:1,
        components:[{name:'lodash',version:'4.17.20',type:'library'}]});
      expect((await call('/api/projects/'+randomUUID()+'/dependencies/'+id,'GET',headers)).status).toBe(404);
    } finally { if (server.listening) await new Promise<void>(resolve => server.close(() => resolve())); }
  });
});
