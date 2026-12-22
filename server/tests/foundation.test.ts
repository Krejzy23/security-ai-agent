import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { Server } from 'node:http';
import { request as httpRequest } from 'node:http';
import pino from 'pino';
import { parseConfig } from '../src/config/index.js';
import { createApp } from '../src/app.js';
import { openDatabase } from '../src/db/client.js';
import { applyMigrations } from '../src/db/migration.js';
import type { AppDatabase } from '../src/db/client.js';

describe('foundation', () => {
  let directory: string;
  let database: AppDatabase;
  let server: Server;
  let url: string;
  const config = parseConfig({ PORT: '4317' });

  beforeEach(async () => {
    directory = mkdtempSync(join(tmpdir(), 'appsec-test-'));
    database = openDatabase(join(directory, 'test.sqlite'));
    applyMigrations(database);
    server = createApp(config, database, pino({ enabled: false })).listen(0, '127.0.0.1');
    await new Promise<void>((resolve, reject) => {
      server.once('listening', resolve);
      server.once('error', reject);
    });
    const address = server.address();
    if (!address || typeof address === 'string') throw new Error('Missing test address');
    url = `http://127.0.0.1:${address.port}`;
  });

  afterEach(async () => {
    if (server?.listening) await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    if (database.sqlite.open) database.close();
    rmSync(directory, { recursive: true, force: true });
  });

  const request = (path: string, options: { method?: string; headers?: Record<string, string>; body?: string } = {}) =>
    new Promise<Response>((resolve, reject) => {
      const req = httpRequest(url + path, {
        method: options.method ?? 'GET',
        headers: {
          Host: '127.0.0.1:4317',
          ...(options.body ? { 'Content-Length': Buffer.byteLength(options.body) } : {}),
          ...options.headers,
        },
      }, (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk: Buffer) => chunks.push(chunk));
        res.on('error', reject);
        res.on('end', () => {
          const headers = new Headers();
          for (const [name, value] of Object.entries(res.headers)) {
            if (value !== undefined) headers.set(name, String(value));
          }
          resolve(new Response(Buffer.concat(chunks).toString(), { status: res.statusCode ?? 500, headers }));
        });
      });
      req.on('error', reject);
      req.end(options.body);
    });

  it('creates tables and reapplies migrations safely', () => {
    applyMigrations(database);
    const tables = database.sqlite.prepare("SELECT name FROM sqlite_master WHERE type = 'table'").pluck().all();
    expect(tables).toEqual(expect.arrayContaining(['projects', 'scans', 'scanner_runs', 'findings']));
    expect(database.sqlite.pragma('foreign_keys', { simple: true })).toBe(1);
    expect(database.sqlite.pragma('journal_mode', { simple: true })).toBe('wal');
    expect(() => database.sqlite.prepare("INSERT INTO scans (id, project_id, mode, status, selected_scanners, created_at) VALUES ('s','missing','static','queued','[]','now')").run()).toThrow();
  });

  it('rejects invalid config and fixes bind host', () => {
    expect(() => parseConfig({ PORT: '0' })).toThrow('Invalid server configuration');
    expect(parseConfig({ HOST: '0.0.0.0' }).host).toBe('127.0.0.1');
  });

  it('reports database readiness and returns safe missing-route errors', async () => {
    const response = await request('/api/health');
    expect(response.status).toBe(200);
    expect(await response.json()).toEqual({ data: { status: 'ok', database: 'connected' } });
    expect(response.headers.get('cache-control')).toBe('no-store');
    const missing = await request('/api/unknown');
    expect(missing.status).toBe(404);
    expect(await missing.json()).toEqual({ error: { code: 'NOT_FOUND', message: 'Endpoint not found' } });
    database.close();
    expect((await request('/api/health')).status).toBe(503);
  });

  it('rejects foreign hosts, origins and cross-site calls', async () => {
    expect((await request('/api/health', { headers: { Host: 'attacker.example' } })).status).toBe(403);
    expect((await request('/api/health', { headers: { Origin: 'https://attacker.example' } })).status).toBe(403);
    expect((await request('/api/health', { headers: { 'Sec-Fetch-Site': 'cross-site' } })).status).toBe(403);
    expect((await request('/api/health', { method: 'POST' })).status).toBe(403);
  });

  it('protects the ZAP reset endpoint and requires an explicit confirmation', async () => {
    const path = '/api/scanners/zap/session/reset';
    const headers = { Origin: 'http://127.0.0.1:5173', 'Content-Type': 'application/json' };
    expect((await request(path, { method: 'POST', headers, body: JSON.stringify({ confirmed: true }) })).status).toBe(401);
    const session = await request('/api/session', { headers: { 'X-AppSec-Client': '1' } });
    const authorized = { ...headers, Authorization: `Bearer ${(await session.json()).data.token}` };
    expect((await request(path, { method: 'POST', headers: authorized, body: JSON.stringify({ confirmed: false }) })).status).toBe(400);
    expect((await request(path, { method: 'POST', headers: authorized, body: JSON.stringify({ confirmed: true, url: 'https://other.example.com' }) })).status).toBe(400);
    expect((await request(path, { method: 'POST', headers: authorized, body: JSON.stringify({ confirmed: true }) })).status).toBe(503);
  });

  it('handles malformed and oversized JSON safely', async () => {
    const headers = { Origin: 'http://127.0.0.1:5173', 'Content-Type': 'application/json' };
    const malformed = await request('/api/unknown', { method: 'POST', headers, body: '{invalid' });
    expect(malformed.status).toBe(400);
    expect(await malformed.json()).toEqual({ error: { code: 'INVALID_REQUEST', message: 'Invalid request body' } });
    expect((await request('/api/unknown', { method: 'POST', headers, body: JSON.stringify('a'.repeat(17000)) })).status).toBe(413);
  });
});
