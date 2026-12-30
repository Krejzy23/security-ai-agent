import { constants } from 'node:fs';
import { open, realpath, stat } from 'node:fs/promises';
import { isAbsolute, resolve, join, relative, sep } from 'node:path';
import { z } from 'zod';

export class InputError extends Error {
  constructor(public readonly code: string, message: string, public readonly status = 400) {
    super(message);
  }
}

export async function approvedProject(path: string, roots: string[]) {
  if (!isAbsolute(path) || path.split(/[\\/]/).includes('..') || path.includes('\0')) {
    throw new InputError('INVALID_PATH', 'An absolute canonical directory is required');
  }
  const canonical = resolve(path);
  if (!roots.includes(canonical)) throw new InputError('NOT_APPROVED', 'Directory is not in the approved project list', 403);
  try {
    if (await realpath(canonical) !== canonical || !(await stat(canonical)).isDirectory()) throw new Error();
  } catch {
    throw new InputError('INVALID_PATH', 'Approved directory is unavailable or contains a symlink');
  }
  return canonical;
}

async function readJson(root: string, name: string) {
  const path = join(root, name);
  const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await handle.stat();
    if (!info.isFile() || info.size > 16 * 1024 * 1024 || info.nlink !== 1) throw new Error();
    const buffer = Buffer.alloc(info.size + 1);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    if (bytesRead !== info.size || await realpath(root) !== root || await realpath(path) !== path) throw new Error();
    return JSON.parse(buffer.subarray(0, bytesRead).toString('utf8')) as unknown;
  } finally { await handle.close(); }
}

export const packageName = z.string().max(214).regex(/^(?:@[a-z0-9._-]+\/)?[a-z0-9][a-z0-9._-]*$/);
export const packageVersion = z.string().max(100).regex(/^\d+\.\d+\.\d+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/);
const registryRange = /^[0-9A-Za-z.*^~<>=| +.-]+$/;
const dependencySpec = z.string().max(200).refine(value => {
  if (registryRange.test(value)) return true;
  if (!value.startsWith('npm:')) return false;
  const alias = value.slice(4);
  const separator = alias.lastIndexOf('@');
  // npm aliases still resolve through the registry; reject URLs and local targets.
  return separator > 0 &&
    packageName.safeParse(alias.slice(0, separator)).success &&
    registryRange.test(alias.slice(separator + 1));
}, 'Unsupported registry dependency specification');
const dependencyMap = z.record(packageName, dependencySpec);
const packageEntry = z.object({
  license: z.unknown().optional(),
  name: packageName.optional(), version: packageVersion.optional(),
  dependencies: dependencyMap.optional(), devDependencies: dependencyMap.optional(),
  optionalDependencies: dependencyMap.optional(), peerDependencies: dependencyMap.optional(),
  dev: z.boolean().optional(), optional: z.boolean().optional(), devOptional: z.boolean().optional(),
  link: z.literal(false).optional(),
  resolved: z.string().max(2000).optional(),
});
const lockSchema = z.object({ lockfileVersion: z.union([z.literal(2), z.literal(3)]), packages: z.record(z.string().max(2048), packageEntry) });

export async function projectSnapshot(root: string, roots: string[]) {
  await approvedProject(root, roots);
  try {
    const manifest = z.object({ dependencies: dependencyMap.optional(), devDependencies: dependencyMap.optional(), optionalDependencies: dependencyMap.optional(), peerDependencies: dependencyMap.optional(), workspaces: z.never().optional() }).parse(await readJson(root, 'package.json'));
    const lock = lockSchema.parse(await readJson(root, 'package-lock.json'));
    const rootEntry = lock.packages[''];
    if (!rootEntry || Object.keys(lock.packages).length > 50000) throw new Error();
    for (const key of ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'] as const) {
      const actual = manifest[key] ?? {};
      const locked = rootEntry[key] ?? {};
      if (Object.keys(actual).length !== Object.keys(locked).length || Object.entries(actual).some(([name, version]) => locked[name] !== version)) throw new Error();
    }
    const packages: Record<string, Omit<z.infer<typeof packageEntry>, 'resolved'>> = Object.create(null);
    const licenses = new Map<string, string | null>();
    packages[''] = { name: 'audit-target', version: '1.0.0', ...manifest };
    for (const [location, entry] of Object.entries(lock.packages)) {
      if (!location) continue;
      if (location.split('/').includes('..') || !/^(?:node_modules\/(?:@[a-z0-9._-]+\/)?[a-z0-9][a-z0-9._-]*\/?)+$/.test(location) || location.endsWith('/') ||
        relative(root, join(root, location)).startsWith('..' + sep) || !entry.version) throw new Error();
      if (entry.resolved) {
        const url = new URL(entry.resolved);
        if (url.protocol !== 'https:' || url.host !== 'registry.npmjs.org' || url.username || url.password || url.search || url.hash) throw new Error();
      }
      const { resolved: _resolved, license, ...safe } = entry;
      if (license != null) licenses.set(location, typeof license === 'string' && license.length <= 80 ? license.trim() : null);
      void _resolved;
      packages[location] = safe;
    }
    return { licenses, manifest: { name: 'audit-target', version: '1.0.0', private: true, ...manifest }, lock: { name: 'audit-target', version: '1.0.0', lockfileVersion: 3, packages } };
  } catch {
    throw new InputError('UNSUPPORTED_PROJECT', 'A synchronized npm lockfile v2/v3 with registry dependencies and regular files is required');
  }
}
