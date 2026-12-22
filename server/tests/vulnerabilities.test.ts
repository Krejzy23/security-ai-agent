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
import { vulnerabilityInventorySchema, vulnerabilityDetailSchema, bulkWorkflowSchema, workflowInputSchema, startScanSchema } from '@appsec/shared';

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
describe('vulnerability lifecycle and CVE coverage', () => {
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
    const retests = service.detail(item.id).retests;
    expect(retests.map(row => [row.scanId, row.observation])).toEqual([[appeared, 'observed'], [failed, 'inconclusive'], [absent, 'not_observed'], [initial, 'observed']]);
    new ScanService(db, config).remove(absent);
    expect(service.inventory().findings.find(row => row.id === item.id)?.recurrenceCount).toBe(0);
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
    } finally { if (server.listening) await new Promise<void>(resolve => server.close(() => resolve())); }
  });
  it('rejects invalid updates, unknown identities and dependency scans without consent', () => {
    expect(workflowInputSchema.safeParse({ status: 'invalid', priority: 'high', assignee: '', note: '' }).success).toBe(false);
    expect(() => service.update('0'.repeat(64), { status: 'resolved', priority: 'unset', note: '', assignee: '' })).toThrow('Vulnerability not found');
    expect(startScanSchema.safeParse({ projectId, scanners: ['osv-scanner'] }).success).toBe(false);
  });
});
