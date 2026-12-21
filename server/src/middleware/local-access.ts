import type { RequestHandler } from 'express';

export function localAccess(port: number): RequestHandler {
  const hosts = new Set([`127.0.0.1:${port}`]);
  const origins = new Set([`http://127.0.0.1:${port}`, 'http://127.0.0.1:5173']);
  return (req, res, next) => {
    const origin = req.get('origin');
    const host = req.get('host');
    if (!host || !hosts.has(host) || (origin && !origins.has(origin)) ||
      req.get('sec-fetch-site') === 'cross-site') {
      res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Local access required' } });
      return;
    }
    if (!['GET', 'HEAD', 'OPTIONS'].includes(req.method) && (!origin || !origins.has(origin))) {
      res.status(403).json({ error: { code: 'FORBIDDEN', message: 'Trusted origin required' } });
      return;
    }
    next();
  };
}
