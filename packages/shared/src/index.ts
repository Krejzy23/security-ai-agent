import { z } from 'zod';

export const healthResponseSchema = z.object({
  data: z.object({
    status: z.enum(['ok', 'unavailable']),
    database: z.enum(['connected', 'unavailable']),
  }),
});

export const errorResponseSchema = z.object({
  error: z.object({ code: z.string(), message: z.string() }),
});

export type HealthResponse = z.infer<typeof healthResponseSchema>;
export type ErrorResponse = z.infer<typeof errorResponseSchema>;
