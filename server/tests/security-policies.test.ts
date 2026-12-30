import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import { mkdtemp, realpath, rm, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { request } from 'node:http';
import pino from 'pino';
import { gateOverviewSchema, policyPreviewSchema, scanGateSchema, securityPolicyInputSchema, type SecurityPolicyConfig } from '@appsec/shared';
import { openDatabase, type AppDatabase } from '../src/db/client.js';
import { applyMigrations } from '../src/db/migration.js';
import { projects, scans, scannerRuns, findings } from '../src/db/schema/index.js';
import { SecurityPolicyService } from '../src/modules/security-policies/service.js';
import { ScanService } from '../src/modules/scans/service.js';
import { ReportService, renderMarkdown } from '../src/modules/reports/service.js';
import { parseConfig } from '../src/config/index.js';
import { createApp } from '../src/app.js';

let db: AppDatabase;
let root: string;
let policies: SecurityPolicyService;
let projectId: string;
let sequence: number;
const config: SecurityPolicyConfig = { findingScope: 'all', limits: { critical: 0, high: 0, medium: null, low: null, info: null, unknown: null }, requiredScanners: ['npm-audit'], blockSecrets: false, blockIncomplete: true };
const fixture = await readFile(new URL('./fixtures/npm-audit.json', import.meta.url), 'utf8');
beforeEach(async () => {
  root = await realpath(await mkdtemp(join(tmpdir(), 'appsec-policy-')));
  db = openDatabase(':memory:'); applyMigrations(db);
  policies = new SecurityPolicyService(db);
  projectId = randomUUID(); sequence = 0;
  db.db.insert(projects).values({ id: projectId, name: 'Policy fixture', sourceType: 'local', sourceReference: root, createdAt: '2026-01-01', updatedAt: '2026-01-01' }).run();
});
afterEach(async () => { db.close(); await rm(root, { recursive: true, force: true }); });
const save = (overrides: Partial<SecurityPolicyConfig> = {}, expectedVersion: number | null = null, enabled = true) => policies.savePolicy(projectId, { enabled, expectedVersion, config: { ...config, ...overrides } });
function scan({ status = 'completed', selected = ['npm-audit'], branch = null, mode = 'static', project = projectId }: {
  status?: 'queued' | 'running' | 'completed' | 'failed' | 'cancelled'; selected?: string[]; branch?: string | null; mode?: string; project?: string;
} = {}) {
  const id = randomUUID();
  db.db.insert(scans).values({ id, projectId: project, mode, status, selectedScanners: selected, sourceBranch: branch, createdAt: new Date(Date.UTC(2026, 0, ++sequence)).toISOString() }).run();
  return id;
}
function run(scanId: string, scannerId = 'npm-audit', version = '10.9.8', status: 'completed' | 'failed' | 'skipped' | 'cancelled' = 'completed', exceptions = 0, adapterRevision = 1) {
  const id = randomUUID();
  db.db.insert(scannerRuns).values({ id, scanId, scannerId, version, status, summary: { exceptions, adapterRevision } }).run();
  return id;
}
function finding(runId: string, fingerprint: string, severity: 'critical' | 'high' | 'medium' = 'high', category = 'sca') {
  const id = randomUUID();
  db.db.insert(findings).values({ id, scannerRunId: runId, fingerprint, ruleId: 'fixture', category, severity, title: 'Synthetic finding', description: 'fixture', identifiers: [], redactedEvidence: 'synthetic-server-secret', reviewStatus: 'false_positive' }).run();
  return id;
}

describe('security policies and deterministic gates', () => {
  it('keeps simulations read-only and uses only the latest local gate for the current version', () => {
    const overview = () => gateOverviewSchema.parse(policies.overview()).find(row=>row.projectId===projectId)!;
    expect(overview().state).toBe('missing_policy');
    expect(()=>policies.preview(projectId,config)).toThrow('finished');
    const first = save();
    expect(overview().state).toBe('no_scan');
    const clean = scan();
    run(clean);
    expect(overview().state).toBe('unevaluated');
    policies.evaluate(clean,first.id);
    expect(overview().state).toBe('passed');
    expect(policies.preview(projectId,config).recorded).toEqual({version:1,outcome:'passed'});
    const next = save({requiredScanners:['npm-audit','semgrep']},first.version);
    expect(overview().state).toBe('outdated');
    const simulated = policyPreviewSchema.parse(policies.preview(projectId,next.config));
    expect(simulated.recorded).toBeNull();
    expect(simulated).toMatchObject({scanId:clean,result:{outcome:'failed'}});
    expect(policies.history().total).toBe(1);
    expect(policies.policies(projectId).current?.id).toBe(next.id);
    policies.evaluate(clean,next.id);
    expect(overview().state).toBe('failed');
    expect(policies.history(0,{projectId,outcome:'failed',origin:'manual'})).toMatchObject({total:1,evaluations:[{policy:{id:next.id}}]});
    expect(policies.history(0,{projectId,origin:'automatic'}).total).toBe(0);
    expect(policies.history(0,{projectId:randomUUID()}).total).toBe(0);
    expect(policies.history(50,{projectId}).total).toBe(2);
    scan({status:'running'});
    expect(overview().state).toBe('pending');
    expect(policies.preview(projectId,config).scanId).toBe(clean);
    save({},next.version,false);
    expect(overview().state).toBe('disabled');
  });
  it('creates immutable policy revisions and rejects stale edits and invalid scanner options', () => {
    const first = save();
    const second = save({ blockIncomplete: false }, first.version);
    expect(second.version).toBe(2);
    expect(policies.policies(projectId).versions.map(row => [row.version, row.config.blockIncomplete])).toEqual([[2, false], [1, true]]);
    expect(() => save({}, first.version)).toThrow('Refresh');
    expect(securityPolicyInputSchema.safeParse({ expectedVersion: null, enabled: true, config: { ...config, requiredScanners: ['zap-active'] } }).success).toBe(false);
    expect(securityPolicyInputSchema.safeParse({ expectedVersion: null, enabled: true, config: { ...config, limits: { ...config.limits, high: -1 } } }).success).toBe(false);
    const disabled = save({}, second.version, false);
    expect(disabled.enabled).toBe(false);
    const id = scan(); run(id); policies.bind(id, projectId);
    expect(policies.gate(id).state).toBe('not_configured');
  });
  it('blocks reported threshold violations and secrets despite separate human feedback', () => {
    const policy = save({ requiredScanners: ['npm-audit', 'gitleaks'], blockSecrets: true });
    const id = scan({ selected: ['npm-audit', 'gitleaks'] });
    const high = finding(run(id), 'high');
    const secret = finding(run(id, 'gitleaks'), 'secret', 'high', 'secret');
    const gate = policies.evaluate(id, policy.id);
    expect(gate.result.outcome).toBe('failed');
    expect(gate.result.checks.find(row => row.code === 'secrets')).toMatchObject({ outcome: 'failed', actual: 1, findingIds: [secret] });
    expect(gate.result.checks.find(row => row.code === 'severity_limit' && row.label.includes('high'))).toMatchObject({ actual: 2, limit: 0, findingIds: expect.arrayContaining([high, secret]) });
    expect(JSON.stringify(gate)).not.toContain('synthetic-server-secret');
    const report = new ReportService(db, parseConfig({})).build(id);
    expect(report.securityGate.primaryEvaluation?.id).toBe(gate.id);
    expect(renderMarkdown(report)).toContain('## Security Gate');
    expect(renderMarkdown(report)).not.toContain('synthetic-server-secret');
    expect(policies.evaluate(id, policy.id).id).toBe(gate.id);
  });
  it('passes fully covered allowed scans and fails missing required scanners, partial and cancelled runs', () => {
    const policy = save();
    const clean = scan(); finding(run(clean), 'medium', 'medium');
    expect(policies.evaluate(clean, policy.id).result.outcome).toBe('passed');
    const missing = scan({ selected: ['semgrep'] }); run(missing, 'semgrep');
    expect(policies.evaluate(missing, policy.id).result.checks.find(row => row.code === 'required_scanner')?.outcome).toBe('failed');
    const partial = scan(); run(partial, 'npm-audit', '10.9.8', 'completed', 1);
    expect(policies.evaluate(partial, policy.id).result.outcome).toBe('failed');
    const cancelled = scan({ status: 'cancelled' }); run(cancelled, 'npm-audit', '10.9.8', 'cancelled');
    expect(policies.evaluate(cancelled, policy.id).result.outcome).toBe('failed');
    const relaxed = save({ requiredScanners: [], blockIncomplete: false }, policy.version);
    const failed = scan({ status: 'failed' }); run(failed, 'npm-audit', '10.9.8', 'failed');
    expect(policies.evaluate(failed, relaxed.id).result.outcome).toBe('inconclusive');
    const secretPolicy = save({ requiredScanners: [], blockSecrets: true, blockIncomplete: false }, relaxed.version);
    expect(policies.evaluate(clean, secretPolicy.id).result.outcome).toBe('failed');
  });
  it('compares only the immediately preceding matching asset/branch and scanner version for new findings', () => {
    const policy = save({ findingScope: 'new' });
    const baseline = scan(); finding(run(baseline), 'existing');
    expect(policies.evaluate(baseline, policy.id).result.outcome).toBe('failed');
    const otherBranch = scan({ branch: 'feature' }); finding(run(otherBranch), 'new');
    const unchanged = scan(); finding(run(unchanged), 'existing');
    const unchangedResult = policies.evaluate(unchanged, policy.id).result;
    expect(unchangedResult).toMatchObject({ outcome: 'passed', baselineScanId: baseline, comparableScanners: ['npm-audit'] });
    const changed = scan(); const changedRun = run(changed); finding(changedRun, 'existing'); const added = finding(changedRun, 'new');
    expect(policies.evaluate(changed, policy.id).result.checks.find(row => row.label === 'New high findings')).toMatchObject({ outcome: 'failed', actual: 1, findingIds: [added] });
    const differentVersion = scan(); run(differentVersion, 'npm-audit', '11.0.0');
    expect(policies.evaluate(differentVersion, policy.id).result).toMatchObject({ outcome: 'failed', excludedScanners: ['npm-audit'] });
    const adapterChanged = scan(); run(adapterChanged, 'npm-audit', '11.0.0', 'completed', 0, 2);
    expect(policies.evaluate(adapterChanged, policy.id).result).toMatchObject({ outcome: 'failed', excludedScanners: ['npm-audit'] });
  });
  it('binds the queued scan to the active policy and preserves the historical verdict after policy changes', async () => {
    const strict = save();
    let release!: () => void;
    const barrier = new Promise<void>(resolve => { release = resolve; });
    const service = new ScanService(db, parseConfig({ APPROVED_PROJECT_ROOTS: JSON.stringify([root]) }), async (_root, _roots, _cli, _signal, version) => {
      await barrier; version('10.9.8');
      return { stdout: fixture, code: 1, packages: { 'node_modules/lodash': { version: '4.17.20' } } };
    });
    try {
      const id = await service.start(projectId, ['npm-audit']);
      expect(policies.gate(id)).toMatchObject({ state: 'pending', boundPolicy: { id: strict.id } });
      const relaxed = save({ limits: { ...config.limits, high: null } }, strict.version);
      release();
      await vi.waitFor(() => expect(policies.gate(id).state).toBe('failed'));
      expect(scanGateSchema.parse(policies.gate(id)).primaryEvaluation).toMatchObject({ origin: 'automatic', policy: { id: strict.id } });
      expect(policies.evaluate(id, relaxed.id).result.outcome).toBe('passed');
      expect(policies.gate(id).state).toBe('failed');
      expect(policies.history().total).toBe(2);
      service.remove(id);
      expect(policies.history().total).toBe(0);
      expect(policies.policies(projectId).total).toBe(2);
      expect(db.sqlite.pragma('foreign_key_check')).toEqual([]);
    } finally { release(); await service.shutdown(); }
  });
  it('validates project scope, pending and lab scans and recovers interrupted automatic evaluations', () => {
    const policy = save();
    const other = randomUUID();
    db.db.insert(projects).values({ id: other, name: 'Other', sourceType: 'local', sourceReference: '/fixture-other', createdAt: '2026-01-01', updatedAt: '2026-01-01' }).run();
    expect(() => policies.evaluate(scan({ project: other }), policy.id)).toThrow('not found');
    const lab = scan({ mode: 'zap-passive' });
    expect(policies.gate(lab).state).toBe('not_applicable');
    expect(() => policies.evaluate(lab, policy.id)).toThrow('static scans');
    const queued = scan({ status: 'queued' }); policies.bind(queued, projectId);
    expect(() => policies.evaluate(queued, policy.id)).toThrow('finish');
    new ScanService(db, parseConfig({})).recover();
    expect(policies.gate(queued)).toMatchObject({ state: 'failed', primaryEvaluation: { origin: 'automatic' } });
  });
  it('requires local session, trusted origin and strict policy request validation', async () => {
    const serverConfig = parseConfig({ APPROVED_PROJECT_ROOTS: JSON.stringify([root]) });
    const server = createApp(serverConfig, db, pino({ enabled: false })).listen(0, '127.0.0.1');
    try {
      await new Promise<void>((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Missing test address');
      const call = (path: string, method = 'GET', headers: Record<string, string> = {}, body?: object) => new Promise<{ status: number; text: string }>((resolve, reject) => {
        const req = request({ hostname: '127.0.0.1', port: address.port, path, method, headers: { Host: `127.0.0.1:${serverConfig.port}`, ...headers, ...(body ? { 'Content-Type': 'application/json' } : {}) } }, res => { let text = ''; res.setEncoding('utf8'); res.on('data', chunk => { text += chunk; }); res.on('end', () => resolve({ status: res.statusCode ?? 500, text })); });
        req.on('error', reject); req.end(body ? JSON.stringify(body) : undefined);
      });
      const path = `/api/security-policies/${projectId}`;
      expect((await call(path)).status).toBe(401);
      expect((await call('/api/security-gates')).status).toBe(401);
      expect((await call(`/api/github-actions/${projectId}/history`)).status).toBe(401);
      expect((await call(`/api/github-actions/${projectId}/workflow`, 'POST', { Origin: `http://127.0.0.1:${serverConfig.port}` }, {})).status).toBe(401);
      const session = await call('/api/session', 'GET', { 'X-AppSec-Client': '1' });
      const auth = { Authorization: `Bearer ${JSON.parse(session.text).data.token}` };
      const trusted = { ...auth, Origin: `http://127.0.0.1:${serverConfig.port}` };
      const input = { enabled: true, config, expectedVersion: null };
      expect((await call(path, 'POST', auth, input)).status).toBe(403);
      expect((await call(path, 'POST', { ...auth, Origin: 'https://foreign.invalid' }, input)).status).toBe(403);
      expect((await call(path, 'POST', trusted, { ...input, command: 'arbitrary' })).status).toBe(400);
      const saved = await call(path, 'POST', trusted, input);
      expect(saved.status).toBe(201);
      const policyId = JSON.parse(saved.text).data.id;
      const scanId = scan(); run(scanId);
      expect((await call('/api/security-gates/overview')).status).toBe(401);
      expect((await call('/api/security-gates?outcome=invalid','GET',auth)).status).toBe(400);
      expect((await call(path+'/preview','POST',auth,{config})).status).toBe(403);
      expect((await call(path+'/preview','POST',trusted,{config,extra:true})).status).toBe(400);
      const preview=await call(path+'/preview','POST',trusted,{config});
      expect(preview.status).toBe(200);
      expect(policyPreviewSchema.parse(JSON.parse(preview.text).data).scanId).toBe(scanId);
      expect(policies.history().total).toBe(0);
      expect((await call(`/api/security-gates/scans/${scanId}/evaluate`, 'POST', auth, { policyId })).status).toBe(403);
      expect((await call(`/api/security-gates/scans/${scanId}/evaluate`, 'POST', trusted, { policyId })).status).toBe(200);
      expect(scanGateSchema.parse(JSON.parse((await call(`/api/security-gates/scans/${scanId}`, 'GET', auth)).text).data).state).toBe('passed');
      const overview=await call('/api/security-gates/overview','GET',auth);
      expect(gateOverviewSchema.parse(JSON.parse(overview.text).data)[0]?.state).toBe('passed');
      const filtered=await call('/api/security-gates?projectId='+projectId+'&outcome=passed&origin=manual','GET',auth);
      expect(JSON.parse(filtered.text).data.total).toBe(1);
    } finally { if (server.listening) await new Promise<void>(resolve => server.close(() => resolve())); }
  });
});
