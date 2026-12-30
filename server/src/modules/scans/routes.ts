import { inventoryHistory, readInventory, cyclonedx } from '../projects/dependencies.js';
import { Router, json } from 'express';
import { networkRoutes } from '../lab/network.js';
import { randomUUID, randomBytes, timingSafeEqual } from 'node:crypto';
import { eq } from 'drizzle-orm';
import { z } from 'zod';
import type { AppDatabase } from '../../db/client.js';
import type { Config } from '../../config/index.js';
import { projects } from '../../db/schema/index.js';
import { approval, requireManagement, reviewTarget, registerApproved, revokeApproval } from '../projects/approvals.js';
import { approvedProject, InputError } from '../projects/source.js';
import { approvedRepository } from '../projects/github.js';
import { scannerRegistry } from '../scanners/registry.js';
import type { ScanService } from './service.js';
import { pdfOptionsSchema, gateHistoryFilterSchema, securityPolicyConfigSchema, assetReviewSchema, registerProjectSchema, startScanSchema, workflowInputSchema, bulkWorkflowSchema, vulnerabilityIdSchema, assetCriticalitySchema, cveScheduleInputSchema, securityPolicyInputSchema, ciWorkflowInputSchema, ciResultSchema, comparisonResolveInputSchema } from '@appsec/shared';
import { aiRoutes } from '../ai/routes.js';
import { AiService } from '../ai/service.js';
import { memoryRoutes } from '../memory/routes.js';
import { MemoryService } from '../memory/service.js';
import { VulnerabilityService } from '../vulnerabilities/service.js';
import { CveMonitorService } from '../cve-monitor/service.js';
import { SecurityPolicyService } from '../security-policies/service.js';
import { checkAttempt, inspectActions } from '../github-actions/inspect.js';
import { ciAttemptInputSchema, ciInspectionInputSchema } from '@appsec/shared';
import { CiHistory } from '../github-actions/history.js';
import { exportWorkflow } from '../github-actions/workflow.js';
import { projectTrend } from '../reports/trend.js';
import { composeSummary } from '../reports/summary.js';
import { preparePdf } from '../reports/pdf.js';
import { ReportService, renderMarkdown } from '../reports/service.js';

export function auditRoutes(config: Config, database: AppDatabase, service: ScanService, ai = new AiService(database, config), monitor = new CveMonitorService(database, config, service)) {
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
    if (!/^\/(projects|scanners|scans|ai|memory|vulnerabilities|cve-monitor|security-policies|security-gates|github-actions)(\/|$)/.test(req.path)) { next(); return; }
    const provided = req.get('authorization') ?? '';
    const expected = `Bearer ${token}`;
    if (Buffer.byteLength(provided) !== Buffer.byteLength(expected) || !timingSafeEqual(Buffer.from(provided), Buffer.from(expected))) {
      res.status(401).json({ error: { code: 'UNAUTHORIZED', message: 'Local session required' } });
      return;
    }
    next();
  });
  router.use('/projects/:projectId/network', json({limit:'384kb',inflate:false}), networkRoutes(database,config));
  router.get('/projects', (_req, res) => { res.json({ data: database.db.select().from(projects).all().map(project => {
      const target = project.sourceType === 'local' ? config.lab.targets.find(item => item.projectRoot === project.sourceReference) : undefined;
      return { ...project, approval: approval(database, config, project), ...(target ? { lab: { zapUrl: target.zapUrl, zapCrawlUrls: target.zapCrawlUrls, zapActiveUrl: target.zapActiveUrl, artifact: target.artifact, dynamicAndroid: target.dynamicAndroid, expo: target.expo } } : {}) };
    }) }); });
  router.get('/projects/approvals', (_req, res) => {
    res.json({ data: { enabled: config.assetApprovals } });
  });
  // Keep the reviewed scope server-side. No filesystem grant is created by a preview.
  const reviews = new Map<string, { preview: Awaited<ReturnType<typeof reviewTarget>>; expires: number }>();
  router.post('/projects/preview', async (req, res) => {
    requireManagement(config);
    const preview = await reviewTarget(database, config, assetReviewSchema.parse(req.body));
    const reviewId = randomUUID();
    for (const [id, entry] of reviews) if (entry.expires <= Date.now()) reviews.delete(id);
    if (reviews.size >= 32) reviews.delete(reviews.keys().next().value!);
    reviews.set(reviewId, { preview, expires: Date.now() + 300_000 });
    res.json({ data: { ...preview, reviewId } });
  });
  const confirmation = z.object({ reviewId: z.uuid(), authorized: z.literal(true) }).strict();
  router.post('/projects/approve', async (req, res) => {
    requireManagement(config);
    const { reviewId } = confirmation.parse(req.body);
    const entry = reviews.get(reviewId);
    reviews.delete(reviewId);
    if (!entry || entry.expires <= Date.now())
      throw new InputError('STALE_REVIEW', 'Review the target again before approval.', 409);
    const preview = await reviewTarget(database, config, entry.preview.target);
    if (preview.existingId !== entry.preview.existingId || preview.environment !== entry.preview.environment)
      throw new InputError('STALE_REVIEW', 'Asset changed. Review the target again.', 409);
    res.status(preview.existingId ? 200 : 201).json({ data: registerApproved(database, preview) });
  });
  router.post('/projects/:id/revoke', (req, res) => {
    z.object({ confirmed: z.literal(true) }).strict().parse(req.body);
    const { schedules, jobs } = revokeApproval(database, config, z.uuid().parse(req.params.id));
    for (const job of jobs) service.cancel(job.id);
    for (const schedule of schedules) monitor.pause(schedule.id);
    res.json({ data: { revoked: true } });
  });
  router.get('/projects/:id/dependencies', (req,res) => {
    res.json({data:inventoryHistory(database,z.uuid().parse(req.params.id),config)});
  });
  router.get('/projects/:id/dependencies/:scanId', (req,res) => {
    const snapshot = readInventory(database,z.uuid().parse(req.params.id),z.uuid().parse(req.params.scanId));
    if (req.query.format==='cyclonedx') {
      res.attachment('sbom-'+snapshot.scanId+'.cdx.json').json(cyclonedx(snapshot));
      return;
    }
    res.json({data:snapshot});
  });
  router.get('/projects/:id/trend', (req, res) => { res.json({ data: projectTrend(database, z.uuid().parse(req.params.id)) }); });
  router.post('/projects', async (req, res) => {
    const input = registerProjectSchema.parse(req.body);
    const sourceType = input.sourceType === 'github' ? 'github' : 'local';
    const sourceReference = input.sourceType === 'github'
      ? approvedRepository(input.repository, input.branch, config).repository
      : await approvedProject(input.path, config.approvedRoots);
    if (database.db.select().from(projects).where(eq(projects.sourceReference, sourceReference)).get()) throw new InputError('DUPLICATE_PROJECT', 'Project already registered', 409);
    const now = new Date().toISOString();
    const project: typeof projects.$inferSelect = { id: randomUUID(), name: input.name, sourceType, sourceReference, defaultBranch: input.sourceType === 'github' ? input.branch : null, createdAt: now, updatedAt: now };
    database.db.insert(projects).values(project).run();
    res.status(201).json({ data: project });
  });
  router.get('/scanners', async (_req, res) => {
    res.json({ data: await scannerRegistry(config) });
  });
  router.get('/scanners/zap/session', async (_req, res) => {
    res.json({ data: await service.zapSession() });
  });
  router.post('/scanners/zap/session/reset', async (req, res) => {
    z.object({ confirmed: z.literal(true) }).strict().parse(req.body);
    res.json({ data: await service.resetZapLab() });
  });
  router.get('/scans', (_req, res) => { res.json({ data: service.list() }); });
  router.post('/scans', async (req, res) => {
    const input = startScanSchema.parse(req.body);
    const id = await service.start(input.projectId, input.scanners, input.branch, input.githubConsent, input.labConsent, input.activeConsent, undefined, input.remoteZap,
      input.retestOf ? { baselineId: input.retestOf, networkConsent: input.networkConsent } : undefined);
    res.status(202).json({ data: { id } });
  });
  router.delete('/scans/:id', (req, res) => { const id = z.uuid().parse(req.params.id); monitor.reconcile(); res.json({ data: service.remove(id) }); });
  router.get('/scans/:id', (req, res) => { res.json({ data: service.get(req.params.id) }); });
  router.get('/scans/:id/findings', (req, res) => { res.json({ data: service.findings(req.params.id) }); });
  router.get('/cve-monitor', (req, res) => {
    const offset = z.coerce.number().int().min(0).max(1000000).default(0);
    res.json({ data: monitor.inbox(offset.parse(req.query.alertOffset), offset.parse(req.query.runOffset)) });
  });
  router.get('/cve-monitor/unread', (_req, res) => { res.json({ data: { unread: monitor.unread() } }); });
  router.post('/cve-monitor/schedules', async (req, res) => {
    res.status(201).json({ data: await monitor.enable(cveScheduleInputSchema.parse(req.body)) });
  });
  router.post('/cve-monitor/schedules/:id/pause', (req, res) => { z.object({}).strict().parse(req.body); res.json({ data: monitor.pause(z.uuid().parse(req.params.id)) }); });
  router.post('/cve-monitor/alerts/:id/read', (req, res) => { z.object({}).strict().parse(req.body); res.json({ data: monitor.markRead(z.uuid().parse(req.params.id)) }); });
  const vulnerabilities = new VulnerabilityService(database, config);
  router.get('/vulnerabilities', (req, res) => { res.json({ data: vulnerabilities.inventory(req.query.plan === 'npm') }); });
  router.post('/vulnerabilities/bulk', (req, res) => { res.json({ data: vulnerabilities.bulkUpdate(bulkWorkflowSchema.parse(req.body)) }); });
  router.put('/vulnerabilities/assets/:projectId', (req, res) => {
    const input = z.object({ criticality: assetCriticalitySchema }).strict().parse(req.body);
    res.json({ data: vulnerabilities.setCriticality(z.uuid().parse(req.params.projectId), input.criticality) });
  });
  router.get('/vulnerabilities/:id/detail', (req, res) => {
    const offset = z.coerce.number().int().min(0).max(1000000).default(0);
    res.json({ data: vulnerabilities.detail(vulnerabilityIdSchema.parse(req.params.id), offset.parse(req.query.historyOffset), offset.parse(req.query.retestOffset)) });
  });
  router.put('/vulnerabilities/:id', (req, res) => {
    res.json({ data: vulnerabilities.update(vulnerabilityIdSchema.parse(req.params.id), workflowInputSchema.parse(req.body)) });
  });
  const policies = new SecurityPolicyService(database);
  router.get('/security-policies/:projectId', (req, res) => {
    const offset = z.coerce.number().int().min(0).max(1000000).default(0).parse(req.query.offset);
    res.json({ data: policies.policies(z.uuid().parse(req.params.projectId), offset) });
  });
  router.post('/security-policies/:projectId', (req, res) => {
    res.status(201).json({ data: policies.savePolicy(z.uuid().parse(req.params.projectId), securityPolicyInputSchema.parse(req.body)) });
  });
  router.post('/github-actions/:projectId/check-attempt', async (req,res)=>{
    const data=await checkAttempt(database,config,z.uuid().parse(req.params.projectId),ciAttemptInputSchema.parse(req.body));
    res.json({data});
  });
  router.post('/github-actions/:projectId/inspect', async (req,res)=>{
    const data=await inspectActions(database,config,z.uuid().parse(req.params.projectId),ciInspectionInputSchema.parse(req.body));
    res.json({data});
  });
  router.post('/github-actions/:projectId/workflow', (req, res) => {
    res.json({ data: exportWorkflow(database, config, z.uuid().parse(req.params.projectId), ciWorkflowInputSchema.parse(req.body)) });
  });
  const ciHistory = new CiHistory(database, config);
  router.get('/github-actions/:projectId/history', (req, res) => {
    const offset = z.coerce.number().int().min(0).max(1000000).default(0).parse(req.query.offset);
    res.json({ data: ciHistory.list(z.uuid().parse(req.params.projectId), offset) });
  });
  router.post('/github-actions/:projectId/history', (req, res) => {
    res.status(201).json({ data: ciHistory.import(z.uuid().parse(req.params.projectId), ciResultSchema.parse(req.body)) });
  });
  router.get('/security-gates/overview', (_req, res) => {
    res.json({ data: policies.overview() });
  });
  router.post('/security-policies/:projectId/preview', (req, res) => {
    const input = z.object({ config: securityPolicyConfigSchema }).strict().parse(req.body);
    res.json({ data: policies.preview(z.uuid().parse(req.params.projectId), input.config) });
  });
  router.get('/security-gates', (req, res) => {
    const offset = z.coerce.number().int().min(0).max(1000000).default(0).parse(req.query.offset);
    const filter = gateHistoryFilterSchema.parse({ projectId: req.query.projectId, outcome: req.query.outcome, origin: req.query.origin });
    res.json({ data: policies.history(offset, filter) });
  });
  router.get('/security-gates/scans/:id', (req, res) => { res.json({ data: policies.gate(z.uuid().parse(req.params.id)) }); });
  router.post('/security-gates/scans/:id/evaluate', (req, res) => {
    const input = z.object({ policyId: z.uuid() }).strict().parse(req.body);
    res.json({ data: policies.evaluate(z.uuid().parse(req.params.id), input.policyId) });
  });
  const reports = new ReportService(database, config);
  router.get('/scans/:id/report', (req, res) => {
    const report = reports.build(z.uuid().parse(req.params.id), z.uuid().optional().parse(req.query.baseline));
    const { findings: _findings, ...summary } = report;
    void _findings;
    res.json({ data: summary });
  });
  router.get('/scans/:id/report/comparison-options', (req, res) => { res.json({ data: reports.comparisonScanOptions(z.uuid().parse(req.params.id)) }); });
  router.get('/scans/:id/report/resolution', (req, res) => { res.json({ data: vulnerabilities.comparisonResolution(z.uuid().parse(req.params.id), z.uuid().optional().parse(req.query.baseline)) }); });
  router.post('/scans/:id/report/resolution', (req, res) => { res.json({ data: vulnerabilities.resolveComparison(z.uuid().parse(req.params.id), comparisonResolveInputSchema.parse(req.body)) }); });
  router.post('/scans/:id/report/pdf-summary', async (req, res) => {
    const input = z.object({
      options: pdfOptionsSchema, baselineId: z.uuid().optional(), approved: z.literal(true),
      previous: z.array(z.number().int().min(0).max(7)).max(4).optional(),
    }).strict().parse(req.body);
    const id = z.uuid().parse(req.params.id);
    const report = reports.build(id, input.baselineId);
    const document = preparePdf(database, reports, vulnerabilities, id, input.options, input.baselineId, report);
    const controller = new AbortController();
    res.once('close', () => controller.abort());
    const sentences = await composeSummary(ai, report, input.options, controller.signal, input.previous);
    if (!controller.signal.aborted) res.json({ data: { document, sentences } });
  });
  router.post('/scans/:id/report/pdf', (req, res) => {
    const input = z.object({ options: pdfOptionsSchema, baselineId: z.uuid().optional() }).strict().parse(req.body);
    const id = z.uuid().parse(req.params.id);
    res.json({ data: preparePdf(database, reports, vulnerabilities, id, input.options, input.baselineId) });
  });
  router.get('/scans/:id/report/export', (req, res) => {
    const id = z.uuid().parse(req.params.id);
    const format = z.enum(['json', 'markdown']).parse(req.query.format);
    const baseline = z.uuid().optional().parse(req.query.baseline);
    const report = reports.build(id, baseline);
    res.attachment(`appsec-scan-${id}${baseline ? `-vs-${baseline}` : ''}.${format === 'json' ? 'json' : 'md'}`);
    res.type(format === 'json' ? 'application/json' : 'text/markdown');
    res.send(format === 'json' ? JSON.stringify(report, null, 2) : renderMarkdown(report));
  });
  router.post('/scans/:id/cancel', (req, res) => { res.json({ data: service.cancel(req.params.id) }); });
  router.get('/scans/:id/events', (req, res) => {
    const id = req.params.id;
    service.get(id);
    res.set({ 'Content-Type': 'text/event-stream', 'Cache-Control': 'no-store', 'X-Accel-Buffering': 'no' });
    res.flushHeaders();
    const send = () => {
      try {
        const scan = service.get(id);
        res.write(`data: ${JSON.stringify(scan)}\n\n`);
        if (!['queued', 'running'].includes(scan.status)) res.end();
      } catch (error) {
        if (error instanceof InputError && error.code === 'NOT_FOUND') res.end();
        else res.destroy();
      }
    };
    const timer = setInterval(send, 500);
    res.on('close', () => clearInterval(timer));
    send();
  });
  router.use('/ai', aiRoutes(ai));
  router.use('/memory', memoryRoutes(new MemoryService(database, config)));
  router.use((error: unknown, _req: unknown, res: import('express').Response, next: import('express').NextFunction) => {
    if (error instanceof InputError) { res.status(error.status).json({ error: { code: error.code, message: error.message } }); return; }
    if (error instanceof z.ZodError) { res.status(400).json({ error: { code: 'INVALID_REQUEST', message: 'Invalid request data' } }); return; }
    next(error);
  });
  return router;
}
