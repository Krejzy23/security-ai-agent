import { Router } from 'express';
import type { HealthResponse } from '@appsec/shared';
import type { AppDatabase } from '../../db/client.js';

export function healthRoutes(database: AppDatabase) {
  const router = Router();
  router.get('/', (_req, res) => {
    try {
      database.sqlite.prepare('SELECT projects.id FROM projects LEFT JOIN asset_approvals ON asset_approvals.project_id = projects.id LIMIT 1').all();
      database.sqlite.prepare('SELECT id FROM pdf_usage LIMIT 0').all();
      database.sqlite.prepare('SELECT experiment FROM ai_actions LIMIT 0').all();
      database.sqlite.prepare('SELECT observation, retest_scan_id FROM memory_entries LIMIT 0').all();
      database.sqlite.prepare('SELECT metrics FROM network_captures LIMIT 0').all();
      database.sqlite.prepare('SELECT inventory FROM dependency_snapshots LIMIT 0').all();
      database.sqlite.prepare('SELECT npm_fix FROM findings LIMIT 0').all();
      database.sqlite.prepare('SELECT retest_of FROM scans LIMIT 0').all();
      database.sqlite.prepare('SELECT verification FROM vulnerability_workflow_events LIMIT 0').all();
      const response: HealthResponse = { data: { status: 'ok', database: 'connected' } };
      res.json(response);
    } catch {
      const response: HealthResponse = { data: { status: 'unavailable', database: 'unavailable' } };
      res.status(503).json(response);
    }
  });
  return router;
}
