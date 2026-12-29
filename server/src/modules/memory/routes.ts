import { Router } from 'express';
import { z } from 'zod';
import { aiFeedbackSchema, findingReviewSchema, projectNoteSchema, testObservationSchema } from '@appsec/shared';
import type { MemoryService } from './service.js';

export function memoryRoutes(service: MemoryService) {
  const router = Router();
  router.get('/projects/:id', (req, res) => {
    const offset = z.coerce.number().int().min(0).max(100000).default(0).parse(req.query.offset);
    res.json({ data: service.list(req.params.id, offset) });
  });
  router.get('/projects/:id/evaluation', (req, res) => { res.json({ data: service.evaluate(req.params.id) }); });
  router.post('/reviews', (req, res) => { res.status(201).json({ data: service.review(findingReviewSchema.parse(req.body)) }); });
  router.get('/feedback/:id',(req,res)=>{res.json({data:service.feedbackDetail(z.uuid().parse(req.params.id))});});
  router.post('/feedback', (req, res) => { res.status(201).json({ data: service.feedback(aiFeedbackSchema.parse(req.body)) }); });
  router.post('/notes', (req, res) => { res.status(201).json({ data: service.projectNote(projectNoteSchema.parse(req.body)) }); });
  router.post('/tests', (req, res) => { res.status(201).json({ data: service.testObservation(testObservationSchema.parse(req.body)) }); });
  router.post('/entries/:id/revoke', (req, res) => { res.json({ data: service.revoke(req.params.id) }); });
  return router;
}
