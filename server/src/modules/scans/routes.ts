import { Router } from 'express';
import { randomUUID, randomBytes, timingSafeEqual } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { z } from 'zod';
import type { AppDatabase } from '../../db/client.js';
import type { Config } from '../../config/index.js';
import { projects } from '../../db/schema/index.js';
import { approvedProject, InputError } from '../projects/source.js';
import { scannerRegistry } from '../scanners/registry.js';
import type { ScanService } from './service.js';
import { registerProjectSchema, startScanSchema } from '@appsec/shared';

export function auditRoutes(config: Config, database: AppDatabase, service: ScanService) {
  const router = Router();
  const token = randomBytes(32).toString('hex');
  router.get('/session', (req, res) => {
    if (req.get('x-appsec-client') !== '1' || req.get('sec-fetch-site') === 'same-site') {
      res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Local client required' } });
      return;
    }
    res.json({ data: { token } });
  });
  router.use((req, res, next) => {
    // Unknown routes retain the generic API 404 behavior.
    if (!/^\/(projects|scanners|scans)(\/|$)/.test(req.path)) { next(); return; }
    const provided = req.get('authorization') ?? '';
    const expected = `Bearer ${token}`;
    if (Buffer.byteLength(provided) !== Buffer.byteLength(expected) || !timingSafeEqual(Buffer.from(provided), Buffer.from(expected))) {
      res.status(401).json({ error: { code: 'UNAUTHORIZED', message: 'Local session required' } });
      return;
    }
    next();
  });
  router.get('/projects', (_req, res) => { res.json({ data: database.db.select().from(projects).all() }); });
  router.post('/projects', async (req, res) => {
    const input = registerProjectSchema.parse(req.body);
    const sourceReference = await approvedProject(input.path, config.approvedRoots);
    if (database.db.select().from(projects).where(eq(projects.sourceReference, sourceReference)).get()) throw new InputError('DUPLICATE_PROJECT', 'Project already registered', 409);
    const now = new Date().toISOString();
    const project = { id: randomUUID(), name: input.name, sourceType: 'local' as const, sourceReference, createdAt: now, updatedAt: now };
    database.db.insert(projects).values(project).run();
    res.status(201).json({ data: project });
  });
  router.get('/scanners', async (_req, res) => {
    res.json({ data: await scannerRegistry(config) });
  });
  router.get('/scans', (_req, res) => { res.json({ data: service.list() }); });
  router.post('/scans', async (req, res) => {
    const input = startScanSchema.parse(req.body);
    const id = await service.start(input.projectId, input.scanners);
    res.status(202).json({ data: { id } });
  });
  router.get('/scans/:id', (req, res) => { res.json({ data: service.get(req.params.id) }); });
  router.get('/scans/:id/findings', (req, res) => { res.json({ data: service.findings(req.params.id) }); });
  router.post('/scans/:id/cancel', (req, res) => { res.json({ data: service.cancel(req.params.id) }); });
  router.get('/scans/:id/events', (req, res) => {
    const id = req.params.id;
    service.get(id);
    res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no' });
    res.flushHeaders();
    const send = () => {
      const scan = service.get(id);
      res.write(`data: ${JSON.stringify(scan)}\n\n`);
      if (!['queued', 'running'].includes(scan.status)) res.end();
    };
    const timer = setInterval(send, 500);
    res.on('close', () => clearInterval(timer));
    send();
  });
  router.use((error: unknown, _req: unknown, res: import('express').Response, next: import('express').NextFunction) => {
    if (error instanceof InputError) { res.status(error.status).json({ error: { code: error.code, message: error.message } }); return; }
    if (error instanceof z.ZodError) { res.status(400).json({ error: { code: 'INVALID_REQUEST', message: 'Invalid request data' } }); return; }
    next(error);
  });
  return router;
}
