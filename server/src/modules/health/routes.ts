import { Router } from 'express';
import type { HealthResponse } from '@appsec/shared';
import type { AppDatabase } from '../../db/client.js';

export function healthRoutes(database: AppDatabase) {
  const router = Router();
  router.get('/', (_req, res) => {
    try {
      database.sqlite.prepare('SELECT id FROM projects LIMIT 1').all();
      const response: HealthResponse = { data: { status: 'ok', database: 'connected' } };
      res.json(response);
    } catch {
      const response: HealthResponse = { data: { status: 'unavailable', database: 'unavailable' } };
      res.status(503).json(response);
    }
  });
  return router;
}
