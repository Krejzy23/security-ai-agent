import { z } from 'zod';
import { errorResponseSchema, projectSchema, scanSchema, scanDetailSchema, findingSchema, scannerIdSchema } from '@appsec/shared';
import type { ScannerId } from '@appsec/shared';

let token: Promise<string> | undefined;
async function session() {
  token ??= fetch('/api/session', { headers: { 'X-AppSec-Client': '1' }, cache: 'no-store' }).then(async res => {
    if (!res.ok) throw new Error('Local session unavailable');
    return z.object({ data: z.object({ token: z.string() }) }).parse(await res.json()).data.token;
  }).catch(error => { token = undefined; throw error; });
  return token;
}

async function request(path: string, method = 'GET', body?: unknown, signal?: AbortSignal, retry = true): Promise<Response> {
  const res = await fetch('/api' + path, {
    method, signal, cache: 'no-store',
    headers: { Authorization: `Bearer ${await session()}`, ...(body ? { 'Content-Type': 'application/json' } : {}) },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (res.status === 401 && retry) { token = undefined; return request(path, method, body, signal, false); }
  if (!res.ok) {
    const parsed = errorResponseSchema.safeParse(await res.json().catch(() => null));
    throw new Error(parsed.success ? parsed.data.error.message : 'Local API request failed');
  }
  return res;
}
async function data<T>(path: string, schema: z.ZodType<T>, method = 'GET', body?: unknown) {
  return z.object({ data: schema }).parse(await (await request(path, method, body)).json()).data;
}
export const auditApi = {
  projects: () => data('/projects', z.array(projectSchema)),
  scanners: () => data('/scanners', z.array(scannerSchema)),
  register: (name: string, path: string) => data('/projects', projectSchema, 'POST', { name, path, authorized: true }),
  scans: () => data('/scans', z.array(scanSchema)),
  scan: (id: string) => data(`/scans/${id}`, scanDetailSchema),
  start: (projectId: string, scanners: ScannerId[], networkConsent: boolean) => data('/scans', z.object({ id: z.string() }), 'POST', { projectId, scanners, networkConsent }),
  findings: (id: string) => data(`/scans/${id}/findings`, z.array(findingSchema)),
  cancel: (id: string) => data(`/scans/${id}/cancel`, scanDetailSchema, 'POST', {}),
};
export type Project = z.infer<typeof projectSchema>;
export type Scan = z.infer<typeof scanSchema>;
export type ScanDetail = z.infer<typeof scanDetailSchema>;
export type Finding = z.infer<typeof findingSchema>;
const scannerSchema = z.object({ id: scannerIdSchema, available: z.boolean(), version: z.string().nullable(), reason: z.string().nullable(), networkRequired: z.boolean() });
export type Scanner = z.infer<typeof scannerSchema>;

export async function watchScan(id: string, signal: AbortSignal, onScan: (scan: ScanDetail) => void) {
  const res = await request(`/scans/${id}/events`, 'GET', undefined, signal);
  if (!res.body) throw new Error('Scan progress unavailable');
  const reader = res.body.pipeThrough(new TextDecoderStream()).getReader();
  let buffer = '';
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      buffer += value;
      const events = buffer.split('\n\n');
      buffer = events.pop() ?? '';
      for (const event of events) {
        if (event.startsWith('data: ')) onScan(scanDetailSchema.parse(JSON.parse(event.slice(6))));
      }
    }
  } finally { await reader.cancel().catch(() => undefined); }
}
