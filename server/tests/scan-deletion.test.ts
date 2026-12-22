import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { request as httpRequest } from 'node:http';
import pino from 'pino';
import { createApp } from '../src/app.js';
import { parseConfig } from '../src/config/index.js';
import { openDatabase, type AppDatabase } from '../src/db/client.js';
import { applyMigrations } from '../src/db/migration.js';
import { aiActions, deletedScanAiUsage, findings, memoryEntries, projects, scannerRuns, scans } from '../src/db/schema/index.js';
import { ScanService } from '../src/modules/scans/service.js';
import { AiService } from '../src/modules/ai/service.js';

const config = parseConfig({});

describe('scan deletion', () => {
  let database: AppDatabase;
  let service: ScanService;
  let projectId: string;
  const now = () => new Date().toISOString();
  beforeEach(() => {
    database = openDatabase(':memory:');
    applyMigrations(database);
    service = new ScanService(database, config);
    projectId = randomUUID();
    database.db.insert(projects).values({ id: projectId, name: 'Test fixture', sourceType: 'local', sourceReference: '/fixture', createdAt: now(), updatedAt: now() }).run();
  });
  afterEach(() => database.close());

  function fixture(status: 'completed' | 'failed' | 'cancelled' | 'running' | 'queued' = 'completed') {
    const scanId = randomUUID(), runId = randomUUID(), findingId = randomUUID();
    database.db.insert(scans).values({ id: scanId, projectId, status, mode: 'static', selectedScanners: ['npm-audit'], createdAt: now() }).run();
    database.db.insert(scannerRuns).values({ id: runId, scanId, scannerId: 'npm-audit', status }).run();
    database.db.insert(findings).values({ id: findingId, scannerRunId: runId, fingerprint: 'fixture', category: 'sca', severity: 'high', ruleId: 'test', title: 'Synthetic finding', description: 'Fixture', identifiers: [] }).run();
    return { scanId, runId, findingId };
  }
  function action(scanId: string, findingId: string, status: 'pending' | 'running' | 'completed' | 'failed', parentId: string | null = null) {
    const id = randomUUID();
    database.db.insert(aiActions).values({ id, scanId, findingId, parentId, provider: 'openai', model: 'test-model', status, context: 'synthetic context', estimatedInputTokens: 100, maxOutputTokens: 50, reservedCostMicros: 300, inputRate: '1', outputRate: '1', approvedAt: status === 'pending' ? null : now(), createdAt: now(), inputTokens: status === 'completed' ? 80 : null, outputTokens: status === 'completed' ? 20 : null, estimatedCostMicros: status === 'completed' ? 100 : null }).run();
    return id;
  }

  it('removes one finished scan and its linked records while preserving other scans, project notes and the daily budget', () => {
    const first = fixture(), second = fixture();
    const parent = action(first.scanId, first.findingId, 'completed');
    action(first.scanId, first.findingId, 'failed', parent);
    action(second.scanId, second.findingId, 'completed');
    const note = randomUUID();
    database.db.insert(memoryEntries).values([
      { id: randomUUID(), projectId, scanId: first.scanId, findingId: first.findingId, actionId: parent, kind: 'ai_feedback', rating: 'helpful', note: 'linked feedback', createdAt: now() },
      { id: randomUUID(), projectId, scanId: first.scanId, findingId: first.findingId, kind: 'finding_review', verdict: 'confirmed', note: 'linked review', createdAt: now() },
      { id: note, projectId, kind: 'project_note', note: 'independent note', createdAt: now() },
    ]).run();
    const ai = new AiService(database, config);
    const before = ai.usage(second.scanId);
    expect(service.remove(first.scanId)).toEqual({ id: first.scanId });
    expect(() => service.get(first.scanId)).toThrow('Scan not found');
    expect(service.list().map(scan => scan.id)).toEqual([second.scanId]);
    expect(database.db.select().from(findings).all().map(row => row.id)).toEqual([second.findingId]);
    expect(database.db.select().from(scannerRuns).all().map(row => row.id)).toEqual([second.runId]);
    expect(database.db.select().from(aiActions).all()).toHaveLength(1);
    expect(database.db.select().from(memoryEntries).all().map(row => row.id)).toEqual([note]);
    expect(database.db.select().from(projects).all()).toHaveLength(1);
    expect(ai.usage(second.scanId)).toEqual(before);
    expect(database.db.select().from(deletedScanAiUsage).all()[0]).toMatchObject({ actualInput: 80, actualOutput: 20, chargedTokens: 250, costMicros: 400, unknownCalls: 1 });
    expect(database.sqlite.pragma('foreign_key_check')).toEqual([]);
    expect(() => service.remove(first.scanId)).toThrow('Scan not found');
  });

  it('rejects queued or running scans and scans with a running AI request', () => {
    for (const status of ['queued', 'running'] as const) {
      const { scanId } = fixture(status);
      expect(() => service.remove(scanId)).toThrow('wait for it to finish');
      expect(service.get(scanId).status).toBe(status);
    }
    const finished = fixture('completed');
    action(finished.scanId, finished.findingId, 'running');
    expect(() => service.remove(finished.scanId)).toThrow('Wait for the AI analysis');
    expect(service.findings(finished.scanId)).toHaveLength(1);
    expect(database.db.select().from(deletedScanAiUsage).all()).toHaveLength(0);
  });

  it('enforces local origin and session on DELETE and validates the scan ID', async () => {
    const { scanId } = fixture('cancelled');
    const server = createApp(config, database, pino({ enabled: false }), service).listen(0, '127.0.0.1');
    try {
      await new Promise<void>((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Missing test address');
      const request = (path: string, method: string, headers: Record<string, string> = {}) => new Promise<{ status: number; body: string }>((resolve, reject) => {
        const req = httpRequest({ hostname: '127.0.0.1', port: address.port, path, method, headers: { Host: `127.0.0.1:${config.port}`, ...headers } }, res => {
          const chunks: Buffer[] = [];
          res.on('data', chunk => chunks.push(chunk));
          res.on('end', () => resolve({ status: res.statusCode ?? 500, body: Buffer.concat(chunks).toString() }));
        });
        req.on('error', reject);
        req.end();
      });
      const session = await request('/api/session', 'GET', { 'X-AppSec-Client': '1' });
      const token = JSON.parse(session.body).data.token as string;
      const headers = { Authorization: `Bearer ${token}`, Origin: `http://127.0.0.1:${config.port}` };
      expect((await request(`/api/scans/${scanId}`, 'DELETE', { Origin: headers.Origin })).status).toBe(401);
      expect((await request(`/api/scans/${scanId}`, 'DELETE', { ...headers, Origin: 'https://unauthorized.test' })).status).toBe(403);
      expect((await request('/api/scans/invalid', 'DELETE', headers)).status).toBe(400);
      expect((await request(`/api/scans/${scanId}`, 'GET', headers)).status).toBe(200);
      expect((await request(`/api/scans/${scanId}`, 'DELETE', headers)).status).toBe(200);
      expect((await request(`/api/scans/${scanId}`, 'GET', headers)).status).toBe(404);
      expect((await request(`/api/scans/${scanId}/report`, 'GET', headers)).status).toBe(404);
    } finally { await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve())); }
  });
});
