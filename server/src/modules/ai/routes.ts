import { Router } from 'express';
import { pairRequestSchema, aiApprovalSchema, aiDraftSchema, aiToolApprovalSchema } from '@appsec/shared';
import type { AiService } from './service.js';

export function aiRoutes(service: AiService) {
  const router = Router();
  router.get('/settings', async (_req, res) => { res.json({ data: await service.settings() }); });
  router.get('/scans/:id', (req, res) => { res.json({ data: service.list(req.params.id) }); });
  router.get('/scans/:id/usage', (req, res) => { res.json({ data: service.usage(req.params.id) }); });
  router.post('/pairs',(req,res)=>{res.status(201).json({data:service.preparePair(pairRequestSchema.parse(req.body).labelId)});});
  router.post('/drafts', (req, res) => {
    const input = aiDraftSchema.parse(req.body);
    res.status(201).json({ data: service.draft(input.scanId, input.findingId, input.provider, input.useMemory) });
  });
  router.post('/actions/:id/approve', (req, res) => {
    const input = aiApprovalSchema.parse(req.body);
    res.status(202).json({ data: service.approve(req.params.id, input.cloudConsent, input.paidConsent) });
  });
  router.post('/actions/:id/reject', (req, res) => { res.json({ data: service.reject(req.params.id) }); });
  router.post('/actions/:id/tool', (req, res) => {
    const input = aiToolApprovalSchema.parse(req.body);
    res.status(201).json({ data: service.approveTool(req.params.id, input.tool) });
  });
  return router;
}
