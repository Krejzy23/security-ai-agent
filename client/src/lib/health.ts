import { healthResponseSchema } from '@appsec/shared';
import type { HealthResponse } from '@appsec/shared';

export async function fetchHealth(signal?: AbortSignal): Promise<HealthResponse['data']> {
  const response = await fetch('/api/health', { signal, cache: 'no-store' });
  if (!response.ok && response.status !== 503) throw new Error('API unavailable');
  return healthResponseSchema.parse(await response.json()).data;
}
