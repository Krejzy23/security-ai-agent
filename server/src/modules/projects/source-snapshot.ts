import { constants } from 'node:fs';
import { mkdir, open, opendir, realpath, writeFile } from 'node:fs/promises';
import { join } from 'node:path';
import { approvedProject, InputError } from './source.js';

const excluded = new Set(['.git', 'node_modules', 'dist', 'build', 'coverage', '.next', '.expo', '.turbo', '.cache', '.venv', 'vendor', '.semgrep', '.semgrepignore', '.gitleaks.toml', '.gitleaksignore', '.npmrc', '.DS_Store']);
const maxFile = 1024 * 1024;
const maxTotal = 64 * 1024 * 1024;
const maxEntries = 20000;

export async function sourceSnapshot(root: string, roots: string[], destination: string, signal: AbortSignal, include: (path: string) => boolean = () => true) {
  await approvedProject(root, roots);
  const paths = new Map<string, number>();
  let bytes = 0;
  let entries = 0;
  let skipped = 0;
  await mkdir(destination, { mode: 0o700 });
  async function visit(relative: string, depth: number) {
    if (depth > 40) throw new InputError('SOURCE_LIMIT', 'Source directory depth limit exceeded');
    signal.throwIfAborted();
    const source = join(root, relative);
    if (await realpath(source) !== source) throw new InputError('SOURCE_CHANGED', 'Source directory changed during scan');
    const directory = await opendir(source);
    for await (const entry of directory) {
      signal.throwIfAborted();
      if (++entries > maxEntries) throw new InputError('SOURCE_LIMIT', 'Source entry limit exceeded');
      if (excluded.has(entry.name) || entry.isSymbolicLink() || !/^[a-zA-Z0-9._@()+, =-]{1,200}$/.test(entry.name)) { skipped++; continue; }
      const child = relative ? `${relative}/${entry.name}` : entry.name;
      const path = join(root, child);
      if (entry.isDirectory()) {
        await mkdir(join(destination, child), { mode: 0o700 });
        await visit(child, depth + 1);
        continue;
      }
      if (!entry.isFile() || !include(child)) { skipped++; continue; }
      const handle = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
      try {
        const info = await handle.stat();
        if (!info.isFile() || info.nlink !== 1 || info.size > maxFile) { skipped++; continue; }
        if (bytes + info.size > maxTotal) throw new InputError('SOURCE_LIMIT', 'Source snapshot size limit exceeded');
        const buffer = Buffer.alloc(info.size + 1);
        const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
        if (bytesRead !== info.size || await realpath(path) !== path) throw new InputError('SOURCE_CHANGED', 'Source file changed during scan');
        const data = buffer.subarray(0, bytesRead);
        if (data.includes(0)) { skipped++; continue; }
        try { new TextDecoder('utf-8', { fatal: true }).decode(data); } catch { skipped++; continue; }
        await writeFile(join(destination, child), data, { mode: 0o600, flag: 'wx' });
        paths.set(child, data.toString('utf8').split('\n').length);
        bytes += bytesRead;
      } finally { await handle.close(); }
    }
  }
  await visit('', 0);
  return { paths, skipped };
}
