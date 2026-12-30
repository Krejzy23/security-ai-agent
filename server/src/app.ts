import express from 'express';
import type { ErrorRequestHandler } from 'express';
import helmet from 'helmet';
import type { Logger } from 'pino';
import type { Config } from './config/index.js';
import type { AppDatabase } from './db/client.js';
import { localAccess } from './middleware/local-access.js';
import { healthRoutes } from './modules/health/routes.js';
import { auditRoutes } from './modules/scans/routes.js';
import { ScanService } from './modules/scans/service.js';
import { CveMonitorService } from './modules/cve-monitor/service.js';
import { AiService } from './modules/ai/service.js';

export function createApp(config: Config, database: AppDatabase, logger: Logger, service = new ScanService(database, config), ai = new AiService(database, config), monitor = new CveMonitorService(database, config, service)) {
  const app = express();
  app.disable('x-powered-by');
  app.use(helmet({
    strictTransportSecurity: false,
    contentSecurityPolicy: { directives: { upgradeInsecureRequests: null } },
  }));
  app.use(localAccess(config.port));
  app.use('/api', (_req, res, next) => {
    res.set('Cache-Control', 'no-store');
    next();
  });
  const parseBody = express.json({ limit: '16kb' });
  app.use('/api', (req,res,next) => {
    // Network summaries use their own bounded parser after session authentication.
    if (/^\/projects\/[^/]+\/network\/?$/.test(req.path) && req.method === 'POST') return next();
    parseBody(req,res,next);
  });
  app.use('/api/health', healthRoutes(database));
  app.use('/api', auditRoutes(config, database, service, ai, monitor));
  app.use('/api', (_req, res) => {
    res.status(404).json({ error: { code: 'NOT_FOUND', message: 'Endpoint not found' } });
  });
  app.use(express.static(config.clientPath, { dotfiles: 'deny' }));
  app.use((_req, res) => {
    res.status(404).json({ error: { code: 'NOT_FOUND', message: 'Not found' } });
  });
  const handleError: ErrorRequestHandler = (error: unknown, _req, res, next) => {
    if (res.headersSent) {
      next(error);
      return;
    }
    const status = typeof error === 'object' && error !== null && 'status' in error ? error.status : undefined;
    if (status === 400 || status === 413) {
      res.status(status).json({ error: { code: status === 400 ? 'INVALID_REQUEST' : 'PAYLOAD_TOO_LARGE', message: 'Invalid request body' } });
      return;
    }
    logger.error('Request failed');
    res.status(500).json({ error: { code: 'INTERNAL_ERROR', message: 'Internal server error' } });
  };
  app.use(handleError);
  return app;
}
