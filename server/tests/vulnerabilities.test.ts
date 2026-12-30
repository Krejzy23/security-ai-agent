import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { request } from 'node:http';
import pino from 'pino';
import { createApp } from '../src/app.js';
import { openDatabase, type AppDatabase } from '../src/db/client.js';
import { applyMigrations } from '../src/db/migration.js';
import { projects, scans, scannerRuns, findings } from '../src/db/schema/index.js';
import { parseConfig } from '../src/config/index.js';
import { VulnerabilityService } from '../src/modules/vulnerabilities/service.js';
import { ScanService } from '../src/modules/scans/service.js';
import { vulnerabilityInventorySchema, vulnerabilityDetailSchema, bulkWorkflowSchema, workflowInputSchema, startScanSchema, comparisonResolutionSchema, comparisonResolveInputSchema } from '@appsec/shared';

const config = parseConfig({ OPENAI_API_KEY: 'synthetic-server-key' });
let db: AppDatabase;
let service: VulnerabilityService;
let projectId: string;
let sequence: number;
beforeEach(() => {
  db = openDatabase(':memory:');
  applyMigrations(db);
  service = new VulnerabilityService(db, config);
  projectId = randomUUID();
  sequence = 0;
  db.db.insert(projects).values({ id: projectId, name: 'fixture', sourceType: 'local', sourceReference: '/fixture', createdAt: '2026-01-01', updatedAt: '2026-01-01' }).run();
});
afterEach(() => db.close());
function scan({ observed = true, status = 'completed', branch = null, version = '2.0', exceptions = 0, mode = 'static', scanner = 'osv-scanner' }: {
  observed?: boolean; status?: 'completed' | 'failed'; branch?: string | null; version?: string; exceptions?: number; mode?: string; scanner?: string;
} = {}) {
  const scanId = randomUUID(), runId = randomUUID();
  db.db.insert(scans).values({ id: scanId, projectId, status, sourceBranch: branch, mode, selectedScanners: [scanner], createdAt: new Date(Date.UTC(2026, 0, ++sequence)).toISOString() }).run();
  db.db.insert(scannerRuns).values({ id: runId, scanId, scannerId: scanner, version, status, summary: { exceptions } }).run();
  if (observed) db.db.insert(findings).values({ id: randomUUID(), scannerRunId: runId, fingerprint: 'stable', ruleId: 'fixture', category: 'sca', severity: 'high', title: 'Vulnerability synthetic-server-key', description: 'fixture', identifiers: ['CVE-2025-12345', 'not-a-CVE'], redactedEvidence: 'synthetic-evidence', packageName: 'fixture', packageVersion: '1.0.0' }).run();
  return scanId;
}
describe('npm fix plan',()=>{
  it('compares by branch and advisory across version changes and preserves uncertainty',()=>{
    const options={scanner:'npm-audit'};
    const baseline=scan(options);
    const change=(version:string)=>db.db.update(findings).set({
      fingerprint:version,packageVersion:version,ruleId:'npm:1234',relativePath:'node_modules/fixture',
    }).where(eq(findings.fingerprint,'stable')).run();
    change('1.0.0');
    const retest=scan(options);
    change('1.0.1');
    scan({...options,observed:false,branch:'unrelated'});
    const original=()=>vulnerabilityInventorySchema.parse(service.inventory(true)).fixSnapshots.find(s=>s.scanId===baseline);
    expect(original()).toMatchObject({latestScanId:retest,entries:[{version:'1.0.0',observation:'observed',fix:null}]});
    scan({...options,observed:false,exceptions:1});
    expect(original()?.entries[0]?.observation).toBe('inconclusive');
    scan({...options,observed:false});
    expect(original()?.entries[0]?.observation).toBe('not_observed');
    scan({...options,status:'failed',observed:false});
    expect(original()?.entries[0]?.observation).toBe('inconclusive');
    expect(service.inventory().fixSnapshots).toEqual([]);
  });
});
describe('vulnerability lifecycle and CVE coverage', () => {
  it('refuses closure on partial coverage and on a retest whose original evidence was removed', () => {
    const baseline = scan();
    const partial = scan({ observed: false, exceptions: 2 });
    expect(service.comparisonResolution(partial, baseline).entries).toEqual([]);
    const current = scan({ observed: false });
    db.db.update(scans).set({ retestOf: baseline }).where(eq(scans.id, current)).run();
    const candidate = service.comparisonResolution(current).entries[0]!;
    expect(candidate.eligible).toBe(true);
    new ScanService(db, config).remove(baseline);
    expect(() => service.comparisonResolution(current)).toThrow('previous comparable');
    expect(() => service.resolveComparison(current, { previousScanId: baseline,
      targets: [{ findingId: candidate.findingId, expectedUpdatedAt: candidate.updatedAt }] })).toThrow('earlier');
  });

  it('stores the exact compared commits only on explicit verification and retains them after scan deletion', () => {
    const baseline = scan({ branch: 'main' });
    const id = service.inventory().findings[0]!.id;
    const current = scan({ branch: 'main', observed: false });
    db.db.update(scans).set({ sourceRevision: 'c'.repeat(40) }).where(eq(scans.id, baseline)).run();
    db.db.update(scans).set({ sourceRevision: 'd'.repeat(40), retestOf: baseline }).where(eq(scans.id, current)).run();
    expect(service.detail(id).history).toHaveLength(0);
    const entry = service.comparisonResolution(current).entries[0]!;
    service.resolveComparison(current, { previousScanId: baseline, targets: [{ findingId: entry.findingId, expectedUpdatedAt: null }] });
    new ScanService(db, config).remove(current);
    const event = vulnerabilityDetailSchema.parse(service.detail(id)).history[0]!;
    expect(event.verification).toEqual({ baselineId: baseline, retestId: current, baselineRevision: 'c'.repeat(40), retestRevision: 'd'.repeat(40) });
    expect(event.createdAt).toBe(event.current.updatedAt);
    expect(event.current.status).toBe('resolved');
  });

  it('retains workflow across repeat observations and keeps evidence redacted', () => {
    scan();
    const first = service.inventory().findings[0]!;
    service.update(first.id, { status: 'in_progress', priority: 'high', assignee: 'Alex', note: 'synthetic-server-key' });
    const latest = scan();
    const result = vulnerabilityInventorySchema.parse(new VulnerabilityService(db, config).inventory());
    expect(result.findings).toHaveLength(1);
    expect(result.findings[0]).toMatchObject({ id: first.id, scanId: latest, occurrences: 2, observation: 'observed', workflow: { status: 'in_progress', priority: 'high', assignee: 'Alex' }, identifiers: ['CVE-2025-12345'] });
    expect(JSON.stringify(result)).not.toContain('synthetic-server-key');
    expect(JSON.stringify(result)).not.toContain('synthetic-evidence');
  });
  it('never automatically resolves findings and distinguishes coverage failures and version changes', () => {
    const initial = scan();
    const clean = scan({ observed: false });
    expect(service.inventory().findings[0]).toMatchObject({ observation: 'not_observed', workflow: { status: 'open' }, latestScanId: clean });
    const failed = scan({ observed: false, status: 'failed' });
    expect(service.inventory().findings[0]?.observation).toBe('inconclusive');
    expect(service.inventory().coverage[0]).toMatchObject({ scanId: failed, successfulScanId: clean, status: 'failed' });
    scan({ observed: false, version: '3.0' });
    expect(service.inventory().findings[0]?.observation).toBe('inconclusive');
    scan({ observed: false, exceptions: 1 });
    expect(service.inventory().findings[0]?.observation).toBe('inconclusive');
    expect(service.inventory().findings[0]?.scanId).toBe(initial);
    expect(service.inventory().coverage[0]?.status).toBe('partial');
  });
  it('isolates branch, scanner and lab identities and respects deletion of scan evidence', () => {
    const initial = scan();
    scan({ branch: 'feature' });
    scan({ scanner: 'npm-audit' });
    scan({ mode: 'mobsf-static', scanner: 'mobsf-static' });
    scan({ mode: 'mobsf-static', scanner: 'mobsf-static' });
    expect(service.inventory().findings).toHaveLength(5);
    new ScanService(db, config).remove(initial);
    expect(service.inventory().findings).toHaveLength(4);
    expect(service.inventory().coverage).toHaveLength(2);
    expect(db.sqlite.pragma('foreign_key_check')).toEqual([]);
  });
  it('records ordered human workflow history, due dates, explicit risk acceptance and reopening', () => {
    scan();
    const item = service.inventory().findings[0]!;
    const draft = { status: 'accepted_risk' as const, priority: 'high' as const, assignee: 'Owner', note: '', dueDate: '2026-02-01' };
    expect(() => service.update(item.id, draft)).toThrow('reason');
    const accepted = service.update(item.id, { ...draft, reason: 'Reviewed synthetic-server-key', expectedUpdatedAt: null });
    expect(accepted).toMatchObject({ status: 'accepted_risk', dueDate: '2026-02-01' });
    expect(() => service.update(item.id, { ...draft, status: 'open', expectedUpdatedAt: null })).toThrow('Refresh');
    service.update(item.id, { ...draft, status: 'open', reason: 'Reopened', expectedUpdatedAt: accepted.updatedAt });
    const result = vulnerabilityDetailSchema.parse(service.detail(item.id));
    expect(result.historyTotal).toBe(2);
    expect(result.history[0]).toMatchObject({ previous: { status: 'accepted_risk' }, current: { status: 'open' }, reason: 'Reopened' });
    expect(result.history[1]).toMatchObject({ previous: { status: 'open' }, current: { status: 'accepted_risk' } });
    expect(JSON.stringify(result)).not.toContain('synthetic-server-key');
    expect(workflowInputSchema.safeParse({ ...draft, dueDate: '2026-02-30' }).success).toBe(false);
  });
  it('applies bulk patches atomically and refuses stale or missing targets', () => {
    scan(); scan({ branch: 'feature' });
    const [first, second] = service.inventory().findings;
    const targets = [{ id: first!.id, expectedUpdatedAt: null }, { id: second!.id, expectedUpdatedAt: null }];
    const firstSaved = service.update(first!.id, { status: 'open', priority: 'low', assignee: '', note: 'Keep my note' });
    expect(() => service.bulkUpdate({ targets: [targets[1]!, targets[0]!], patch: { priority: 'urgent' } })).toThrow('Refresh');
    expect(service.inventory().findings.find(row => row.id === second!.id)?.workflow.priority).toBe('unset');
    expect(() => service.bulkUpdate({ targets: [targets[1]!, { id: '0'.repeat(64), expectedUpdatedAt: null }], patch: { priority: 'urgent' } })).toThrow('not found');
    expect(service.detail(second!.id).historyTotal).toBe(0);
    const updated = service.bulkUpdate({ targets: [{ id: first!.id, expectedUpdatedAt: firstSaved.updatedAt }, targets[1]!], patch: { priority: 'urgent', assignee: 'Team' }, reason: 'Triage' });
    expect(updated).toHaveLength(2);
    expect(updated[0]?.workflow).toMatchObject({ note: 'Keep my note', priority: 'urgent', assignee: 'Team' });
    expect(service.detail(second!.id).historyTotal).toBe(1);
    expect(bulkWorkflowSchema.safeParse({ targets: [targets[0], targets[0]], patch: { status: 'open' } }).success).toBe(false);
  });
  it('bulk resolves 125 absent findings from a comparable retest and retains workflow data, evidence and audit history', () => {
    const baseline = scan();
    const runId = db.db.select({ id: scannerRuns.id }).from(scannerRuns).where(eq(scannerRuns.scanId, baseline)).get()!.id;
    db.db.insert(findings).values(Array.from({ length: 124 }, (_, index) => ({ id: randomUUID(), scannerRunId: runId, fingerprint: `other-${index}`, ruleId: 'fixture', category: 'sca', severity: 'high' as const, title: 'Fixture', description: 'fixture', identifiers: [], redactedEvidence: '[REDACTED]' }))).run();
    const first = service.inventory().findings[0]!;
    service.update(first.id, { status: 'in_progress', priority: 'high', assignee: 'Team', note: 'Retain note', dueDate: '2026-02-01' });
    const current = scan({ observed: false });
    const preview = comparisonResolutionSchema.parse(service.comparisonResolution(current));
    expect(preview.previousScanId).toBe(baseline);
    expect(preview.entries).toHaveLength(125);
    expect(preview.entries.every(entry => entry.eligible)).toBe(true);
    const input = comparisonResolveInputSchema.parse({ previousScanId: baseline, targets: preview.entries.map(entry => ({ findingId: entry.findingId, expectedUpdatedAt: entry.updatedAt })) });
    expect(Buffer.byteLength(JSON.stringify(input))).toBeLessThan(16 * 1024);
    const result = service.resolveComparison(current, input);
    expect(result.entries.every(entry => entry.status === 'resolved' && !entry.eligible && entry.reason === 'already_resolved')).toBe(true);
    const inventory = service.inventory();
    expect(inventory.findings).toHaveLength(125);
    expect(inventory.findings.every(item => item.workflow.status === 'resolved' && item.observation === 'not_observed')).toBe(true);
    expect(inventory.findings.find(item => item.id === first.id)?.workflow).toMatchObject({ priority: 'high', assignee: 'Team', note: 'Retain note', dueDate: '2026-02-01' });
    expect(vulnerabilityDetailSchema.parse(service.detail(first.id)).history[0]?.verification)
      .toEqual({ baselineId: baseline, retestId: current, baselineRevision: null, retestRevision: null });
    expect(service.detail(first.id).history[0]).toMatchObject({ previous: { status: 'in_progress' }, current: { status: 'resolved' }, reason: expect.stringContaining(current) });
    expect(db.db.select().from(findings).all()).toHaveLength(125);
    expect(() => service.resolveComparison(current, input)).toThrow('no longer eligible');
  });
  it('rejects stale workflow revisions atomically, unrelated findings and older retests', () => {
    const baseline = scan();
    const runId = db.db.select({ id: scannerRuns.id }).from(scannerRuns).where(eq(scannerRuns.scanId, baseline)).get()!.id;
    db.db.insert(findings).values({ id: randomUUID(), scannerRunId: runId, fingerprint: 'second', ruleId: 'fixture', category: 'sca', severity: 'medium', title: 'Second fixture', description: 'fixture', identifiers: [] }).run();
    const current = scan({ observed: false });
    const preview = service.comparisonResolution(current);
    const targets = preview.entries.map(entry => ({ findingId: entry.findingId, expectedUpdatedAt: entry.updatedAt }));
    const changedId = preview.entries[1]!.vulnerabilityId!;
    service.update(changedId, { status: 'in_progress', priority: 'normal', assignee: '', note: '' });
    expect(() => service.resolveComparison(current, { previousScanId: baseline, targets })).toThrow('Refresh');
    expect(service.inventory().findings.every(row => row.workflow.status !== 'resolved')).toBe(true);
    const fresh = service.comparisonResolution(current);
    expect(() => service.resolveComparison(current, { previousScanId: randomUUID(), targets: [targets[0]!] })).toThrow('Refresh');
    expect(() => service.resolveComparison(current, { previousScanId: baseline, targets: [targets[0]!, { findingId: randomUUID(), expectedUpdatedAt: null }] })).toThrow('no longer eligible');
    expect(service.inventory().findings.every(row => row.workflow.status !== 'resolved')).toBe(true);
    scan();
    expect(service.comparisonResolution(current).entries.every(entry => !entry.eligible && entry.reason === 'newer_retest')).toBe(true);
    expect(() => service.resolveComparison(current, { previousScanId: baseline, targets: fresh.entries.map(entry => ({ findingId: entry.findingId, expectedUpdatedAt: entry.updatedAt })) })).toThrow('no longer eligible');
  });
  it('resolves against an explicitly selected non-adjacent same-branch baseline and blocks cross-branch resolution', () => {
    const first = scan({ branch: 'main' });
    scan({ branch: 'main', observed: false });
    const differentBranch = scan({ branch: 'feature' });
    const latest = scan({ branch: 'main', observed: false });
    expect(service.comparisonResolution(latest).entries).toHaveLength(0);
    const selected = service.comparisonResolution(latest, first);
    expect(selected.previousScanId).toBe(first);
    expect(selected.entries).toHaveLength(1);
    expect(selected.entries[0]!.eligible).toBe(true);
    expect(() => service.comparisonResolution(latest, differentBranch)).toThrow('same branch');
    expect(() => service.resolveComparison(latest, { previousScanId: differentBranch, targets: [{ findingId: selected.entries[0]!.findingId, expectedUpdatedAt: null }] })).toThrow('same branch');
    service.resolveComparison(latest, { previousScanId: first, targets: selected.entries.map(row => ({ findingId: row.findingId, expectedUpdatedAt: row.updatedAt })) });
    expect(service.inventory().findings.find(row => row.branch === 'main')?.workflow.status).toBe('resolved');
    expect(service.inventory().findings.find(row => row.branch === 'feature')?.workflow.status).toBe('open');
  });
  it('excludes retained npm advisories with updated versions and refuses ambiguous remaining dependency rules', () => {
    const before = scan({ scanner: 'npm-audit', version: '10.9.8', observed: false });
    const after = scan({ scanner: 'npm-audit', version: '10.9.8', observed: false });
    const add = (scanId: string, fingerprint: string, ruleId: string, version: string) => {
      const runId = db.db.select({ id: scannerRuns.id }).from(scannerRuns).where(eq(scannerRuns.scanId, scanId)).get()!.id;
      db.db.insert(findings).values({ id: randomUUID(), scannerRunId: runId, fingerprint, ruleId, category: 'sca', severity: 'high', title: 'Fixture', description: 'fixture', packageName: 'fixture', packageVersion: version, relativePath: 'node_modules/fixture', identifiers: [] }).run();
    };
    add(before, 'retained-old', 'npm:1001', '1.0.0'); add(after, 'retained-new', 'npm:1001', '1.1.0');
    add(before, 'ambiguous-old1', 'npm:1002', '1.0.0'); add(before, 'ambiguous-old2', 'npm:1002', '1.0.1'); add(after, 'ambiguous-new', 'npm:1002', '1.1.0');
    add(before, 'removed', 'npm:1003', '1.0.0');
    const preview = service.comparisonResolution(after);
    expect(preview.entries).toHaveLength(3);
    expect(preview.entries.filter(entry => entry.reason === 'still_reported')).toHaveLength(2);
    expect(preview.entries.filter(entry => entry.eligible)).toHaveLength(1);
    const blocked = preview.entries.find(entry => entry.reason === 'still_reported')!;
    expect(() => service.resolveComparison(after, { previousScanId: before, targets: [{ findingId: blocked.findingId, expectedUpdatedAt: null }] })).toThrow('no longer eligible');
  });
  it('tracks comparable retests and recurrence independently of human closure', () => {
    const initial = scan();
    const item = service.inventory().findings[0]!;
    service.update(item.id, { status: 'resolved', priority: 'high', assignee: '', note: 'Reviewed' });
    const absent = scan({ observed: false });
    const failed = scan({ observed: false, status: 'failed' });
    const appeared = scan();
    scan({ branch: 'other', observed: false });
    const updated = service.inventory().findings.find(row => row.id === item.id);
    expect(updated).toMatchObject({ recurrenceCount: 1, observation: 'observed', workflow: { status: 'resolved' } });
    expect(updated?.lastReturn).toMatchObject({ absentId: absent, returnedId: appeared });
    const retests = service.detail(item.id).retests;
    expect(retests.map(row => [row.scanId, row.observation])).toEqual([[appeared, 'observed'], [failed, 'inconclusive'], [absent, 'not_observed'], [initial, 'observed']]);
    new ScanService(db, config).remove(absent);
    expect(service.inventory().findings.find(row => row.id === item.id)).toMatchObject({ recurrenceCount: 0, lastReturn: null });
    expect(service.detail(item.id).historyTotal).toBe(1);
  });
  it('uses reported CVSS and asset criticality only as suggestions', () => {
    const id = scan();
    const run = db.db.select().from(scannerRuns).where(eq(scannerRuns.scanId, id)).get()!;
    db.db.update(findings).set({ severity: 'medium', cvssScore: 7.8, cvssVector: 'CVSS:3.1/AV:N/AC:L' }).where(eq(findings.scannerRunId, run.id)).run();
    const initial = service.inventory().findings[0]!;
    expect(initial).toMatchObject({ cvss: { score: 7.8 }, suggestedPriority: 'high', workflow: { priority: 'unset' } });
    service.setCriticality(projectId, 'critical');
    const actual = service.inventory().findings[0]!;
    expect(actual).toMatchObject({ assetCriticality: 'critical', suggestedPriority: 'urgent', workflow: { priority: 'unset' } });
    expect(() => service.setCriticality(randomUUID(), 'high')).toThrow('Project not found');
  });
  it('requires local session and trusted origin for workflow mutations', async () => {
    scan();
    const id = service.inventory().findings[0]!.id;
    const server = createApp(config, db, pino({ enabled: false })).listen(0, '127.0.0.1');
    try {
      await new Promise<void>((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Missing test address');
      const call = (path: string, method = 'GET', headers: Record<string, string> = {}, body?: object) => new Promise<{ status: number; text: string }>((resolve, reject) => {
        const req = request({ hostname: '127.0.0.1', port: address.port, path, method, headers: { Host: `127.0.0.1:${config.port}`, ...headers, ...(body ? { 'Content-Type': 'application/json' } : {}) } }, res => {
          let text = ''; res.setEncoding('utf8'); res.on('data', chunk => { text += chunk; }); res.on('end', () => resolve({ status: res.statusCode ?? 500, text }));
        });
        req.on('error', reject); req.end(body ? JSON.stringify(body) : undefined);
      });
      expect((await call('/api/vulnerabilities')).status).toBe(401);
      expect((await call(`/api/vulnerabilities/${id}/detail`)).status).toBe(401);
      expect((await call('/api/vulnerabilities/bulk', 'POST')).status).toBe(403);
      const session = await call('/api/session', 'GET', { 'X-AppSec-Client': '1' });
      const auth = { Authorization: `Bearer ${JSON.parse(session.text).data.token}` };
      const trusted = { ...auth, Origin: `http://127.0.0.1:${config.port}` };
      const workflow = { status: 'resolved', priority: 'high', assignee: '', note: 'Reviewed' };
      const path = `/api/vulnerabilities/${id}`;
      expect((await call(path, 'PUT', auth, workflow)).status).toBe(403);
      expect((await call(path, 'PUT', { ...auth, Origin: 'https://foreign.invalid' }, workflow)).status).toBe(403);
      expect((await call(path, 'PUT', trusted, { ...workflow, status: 'fake' })).status).toBe(400);
      expect((await call(path, 'PUT', trusted, workflow)).status).toBe(200);
      expect((await call('/api/vulnerabilities/bulk', 'POST', auth, { targets: [], patch: {} })).status).toBe(403);
      expect((await call('/api/vulnerabilities/bulk', 'POST', trusted, { targets: [], patch: {} })).status).toBe(400);
      expect((await call(`/api/vulnerabilities/assets/${projectId}`, 'PUT', trusted, { criticality: 'critical' })).status).toBe(200);
      expect((await call(`/api/vulnerabilities/${id}/detail`, 'GET', auth)).status).toBe(200);
      const result = await call('/api/vulnerabilities', 'GET', auth);
      expect(vulnerabilityInventorySchema.parse(JSON.parse(result.text).data).findings[0]?.workflow.status).toBe('resolved');
      const baseline = scan({ branch: 'retest' });
      const current = scan({ branch: 'retest', observed: false });
      const resolutionPath = `/api/scans/${current}/report/resolution`;
      expect((await call(resolutionPath)).status).toBe(401);
      const preview = comparisonResolutionSchema.parse(JSON.parse((await call(resolutionPath, 'GET', auth)).text).data);
      const resolutionInput = { previousScanId: baseline, targets: preview.entries.map(entry => ({ findingId: entry.findingId, expectedUpdatedAt: entry.updatedAt })) };
      expect((await call(resolutionPath, 'POST', auth, resolutionInput)).status).toBe(403);
      expect((await call(resolutionPath, 'POST', { ...auth, Origin: 'https://foreign.invalid' }, resolutionInput)).status).toBe(403);
      expect((await call(resolutionPath, 'POST', trusted, { ...resolutionInput, targets: [] })).status).toBe(400);
      expect((await call(resolutionPath, 'POST', trusted, resolutionInput)).status).toBe(200);
      expect(service.inventory().findings.find(item => item.branch === 'retest')?.workflow.status).toBe('resolved');

    } finally { if (server.listening) await new Promise<void>(resolve => server.close(() => resolve())); }
  });
  it('rejects invalid updates, unknown identities and dependency scans without consent', () => {
    expect(workflowInputSchema.safeParse({ status: 'invalid', priority: 'high', assignee: '', note: '' }).success).toBe(false);
    expect(() => service.update('0'.repeat(64), { status: 'resolved', priority: 'unset', note: '', assignee: '' })).toThrow('Vulnerability not found');
    expect(startScanSchema.safeParse({ projectId, scanners: ['osv-scanner'] }).success).toBe(false);
  });
});
