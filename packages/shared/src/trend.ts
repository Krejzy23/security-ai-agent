import { z } from 'zod';
import { policyScannerSchema } from './security-policy.js';

const count = z.number().int().nonnegative();
const countsSchema = z.object({ total: count, critical: count, high: count, medium: count, low: count, info: count, unknown: count });
const measurementSchema = z.object({
  counts: countsSchema,
  coverage: z.array(z.object({ scannerId: policyScannerSchema, version: z.string(), adapterRevision: z.number().int().positive() })),
});
export const projectTrendSchema = z.object({
  projectId: z.string(),
  scans: z.array(z.object({
    scanId: z.string(),
    createdAt: z.string(),
    branch: z.string().nullable(),
    status: z.enum(['completed', 'failed', 'cancelled']),
    all: measurementSchema.nullable(),
    scanners: z.array(z.object({ scannerId: policyScannerSchema, measurement: measurementSchema.nullable() })),
  })),
});
export type ProjectTrend = z.infer<typeof projectTrendSchema>;
export type TrendMeasurement = z.infer<typeof measurementSchema>;
