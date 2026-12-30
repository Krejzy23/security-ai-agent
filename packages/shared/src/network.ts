import { z } from 'zod';

export const networkMethods = ['GET', 'HEAD', 'POST', 'PUT', 'PATCH', 'DELETE', 'OPTIONS', 'OTHER'] as const;
export const maxHarEntries = 5000;
export const maxHosts = 200;
export const maxHarBytes = 10 * 1024 * 1024;

// Canonical HTTP host only. No userinfo, paths, query strings, ports or wildcards.
export const hostSchema = z.string().min(1).max(253).refine(host => {
  if (!/^(?:[a-z0-9.-]+|\[[0-9a-f:]+\])$/.test(host)) return false;
  try {
    if (new URL('https://' + host).hostname !== host) return false;
    return host.startsWith('[') || host.split('.').every(part =>
      /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(part) &&
      !/^(?:gh[pousr]_|github_pat_|sk-|akia|eyj|bearer-|token-|secret-|password-)/i.test(part));
  } catch { return false; }
});
const count = z.number().int().min(0);
const request = z.tuple([
  count.max(maxHosts - 1), z.enum(networkMethods), z.union([z.literal(0), z.number().int().min(100).max(599)]),
  count.max(86400000).nullable(), count.max(10000000000).nullable(),
]);
export const networkInputSchema = z.object({
  hosts: z.array(hostSchema).min(1).max(maxHosts),
  primary: count.max(maxHosts - 1),
  rows: z.array(request).min(1).max(maxHarEntries),
  ignored: count.max(maxHarEntries),
}).strict().refine(value =>
  value.rows.length + value.ignored <= maxHarEntries && value.primary < value.hosts.length &&
  new Set(value.hosts).size === value.hosts.length &&
  value.rows.every(row => row[0] < value.hosts.length) &&
  new Set(value.rows.map(row => row[0])).size === value.hosts.length);
export type NetworkInput = z.infer<typeof networkInputSchema>;
export const networkRefSchema = z.object({
  id: z.uuid(), createdAt: z.iso.datetime(), primaryHost: hostSchema, requests: count,
});
export type NetworkRef = z.infer<typeof networkRefSchema>;
