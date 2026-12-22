import { z } from 'zod';

// Public HTTPS only, on the default port. No credentials, query strings or fragments.
export const remoteZapUrlSchema = z.string().trim().min(1).max(512).refine(value => {
  if (!/^https:\/\/[a-zA-Z0-9.-]+(?:\/[-A-Za-z0-9._~/]*?)?$/.test(value)) return false;
  let url: URL;
  try { url = new URL(value); } catch { return false; }
  const host = url.hostname;
  const labels = host.split('.');
  return labels.length >= 2 && labels.every(label => /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label)) &&
    /^[a-z][a-z0-9-]*$/.test(labels.at(-1) ?? '') &&
    !['localhost', 'local', 'internal', 'test', 'invalid', 'example', 'onion', 'arpa', 'lan', 'home'].includes(labels.at(-1) ?? '') &&
    !value.split('/').slice(3).some(segment => segment === '.' || segment === '..');
}, 'Enter a public HTTPS URL with no port, credentials, query or fragment').transform(value => new URL(value).href);
export const remoteZapInputSchema = z.object({ url: remoteZapUrlSchema, authorized: z.literal(true) }).strict();
export type RemoteZapInput = z.infer<typeof remoteZapInputSchema>;
