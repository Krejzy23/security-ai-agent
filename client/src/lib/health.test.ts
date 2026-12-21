import { afterEach, expect, it, vi } from 'vitest';
import { fetchHealth } from './health';

afterEach(() => vi.unstubAllGlobals());

it('validates actual API status', async () => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response(JSON.stringify({ data: { status: 'ok', database: 'connected' } }))));
  expect(await fetchHealth()).toEqual({ status: 'ok', database: 'connected' });
});

it('rejects malformed health responses', async () => {
  vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{}')));
  await expect(fetchHealth()).rejects.toThrow();
});
