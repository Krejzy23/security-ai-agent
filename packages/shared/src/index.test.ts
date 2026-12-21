import { describe, expect, it } from 'vitest';
import { healthResponseSchema, errorResponseSchema } from './index.js';

describe('API contracts', () => {
  it('accepts a healthy response', () => {
    expect(healthResponseSchema.safeParse({ data: { status: 'ok', database: 'connected' } }).success).toBe(true);
  });
  it('rejects invalid status and missing error code', () => {
    expect(healthResponseSchema.safeParse({ data: { status: 'unknown' } }).success).toBe(false);
    expect(errorResponseSchema.safeParse({ error: { message: 'Failure' } }).success).toBe(false);
  });
});
