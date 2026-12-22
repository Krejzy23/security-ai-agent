import { spawn } from 'node:child_process';
import { mkdir, opendir, lstat, realpath } from 'node:fs/promises';
import { join } from 'node:path';
import { githubBranchSchema, githubRepositorySchema } from '@appsec/shared';
import { InputError } from './source.js';
import { inWorkspace } from '../scanners/runner.js';
import type { Config } from '../../config/index.js';

const GIT = '/usr/bin/git';
const MAX_BYTES = 128 * 1024 * 1024;
const MAX_FILES = 20000;
const REF = 'refs/remotes/origin/selected';

export function approvedRepository(repository: string, branch: string, config: Config) {
  const parsed = githubRepositorySchema.safeParse(repository);
  if (!parsed.success || !config.approvedGitHubRepos.includes(parsed.data)) {
    throw new InputError('NOT_APPROVED', 'GitHub repository is not in the approved repository list', 403);
  }
  const ref = githubBranchSchema.safeParse(branch);
  if (!ref.success) throw new InputError('INVALID_BRANCH', 'Invalid GitHub branch name');
  return { repository: parsed.data, branch: ref.data };
}

export function gitEnvironment(directory: string, token?: string) {
  return {
    PATH: '/usr/bin:/bin', HOME: directory, TMPDIR: directory, XDG_CONFIG_HOME: directory,
    GIT_CONFIG_NOSYSTEM: '1', GIT_CONFIG_GLOBAL: '/dev/null', GIT_TERMINAL_PROMPT: '0',
    GIT_ASKPASS: '/usr/bin/false', GIT_ALLOW_PROTOCOL: 'https', GIT_LFS_SKIP_SMUDGE: '1',
    GIT_OPTIONAL_LOCKS: '0', GIT_CONFIG_COUNT: token ? '1' : '0',
    ...(token ? {
      GIT_CONFIG_KEY_0: 'http.https://github.com/.extraHeader',
      GIT_CONFIG_VALUE_0: `Authorization: Basic ${Buffer.from(`x-access-token:${token}`).toString('base64')}`,
    } : {}),
  };
}

async function checkWorkspaceSize(directory: string) {
  let bytes = 0;
  let count = 0;
  async function visit(path: string, depth: number) {
    if (depth > 60) throw new InputError('GITHUB_LIMIT', 'Git checkout depth limit exceeded');
    let entries;
    try { entries = await opendir(path); } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') return;
      throw error;
    }
    for await (const entry of entries) {
      if (++count > MAX_FILES + 5000) throw new InputError('GITHUB_LIMIT', 'Git workspace entry limit exceeded');
      const child = join(path, entry.name);
      if (entry.isDirectory()) await visit(child, depth + 1);
      else if (entry.isFile()) {
        try { bytes += (await lstat(child)).size; } catch (error) {
          if ((error as NodeJS.ErrnoException).code !== 'ENOENT') throw error;
        }
        if (bytes > MAX_BYTES * 2) throw new InputError('GITHUB_LIMIT', 'Git workspace size limit exceeded');
      }
    }
  }
  await visit(directory, 0);
}

type GitOperation = 'init' | 'fetch' | 'revision' | 'tree' | 'checkout' | 'head';
type GitContext = { directory: string; checkout: string; repository: string; branch: string; revision?: string; token?: string };

export function gitArguments(operation: GitOperation, context: GitContext) {
  const prefix = ['-c', `core.hooksPath=${join(context.directory, 'empty-hooks')}`, '-c', 'credential.helper=',
    '-c', 'http.followRedirects=false', '-c', 'http.sslVerify=true', '-c', 'protocol.allow=never',
    '-c', 'protocol.https.allow=always', '-c', 'core.protectHFS=true', '-c', 'core.protectNTFS=true',
    '-c', 'fetch.recurseSubmodules=false', '-c', 'submodule.recurse=false', '-c', 'gc.auto=0',
    '-c', 'maintenance.auto=false', '-c', 'core.fsmonitor=false'];
  const repo = githubRepositorySchema.parse(context.repository);
  const branch = githubBranchSchema.parse(context.branch);
  const commands: Record<GitOperation, string[]> = {
    init: ['init', '--quiet', '--object-format=sha1', `--template=${join(context.directory, 'empty-hooks')}`, context.checkout],
    fetch: ['fetch', '--depth=1', '--no-tags', '--no-recurse-submodules', '--no-write-fetch-head', '--', `https://github.com/${repo}.git`, `refs/heads/${branch}:${REF}`],
    revision: ['rev-parse', '--verify', `${REF}^{commit}`],
    tree: ['ls-tree', '-r', '-l', '-z', '--full-tree', context.revision ?? ''],
    checkout: ['checkout', '--quiet', '--detach', '--force', context.revision ?? ''],
    head: ['rev-parse', '--verify', 'HEAD^{commit}'],
  };
  if (['tree', 'checkout'].includes(operation) && !/^[a-f0-9]{40}$/.test(context.revision ?? '')) throw new InputError('GITHUB_REVISION', 'Invalid Git commit revision');
  return [...prefix, ...commands[operation]];
}

export type GitExecutor = (operation: GitOperation, context: GitContext, signal: AbortSignal) => Promise<string>;

export const runGit: GitExecutor = async (operation, context, signal) => {
  if (signal.aborted) throw new InputError('GITHUB_CANCELLED', 'GitHub checkout cancelled');
  return new Promise<string>((resolve, reject) => {
    const child = spawn(GIT, gitArguments(operation, context), {
      cwd: operation === 'init' ? context.directory : context.checkout,
      env: gitEnvironment(context.directory, operation === 'fetch' ? context.token : undefined),
      shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'],
    });
    const chunks: Buffer[] = [];
    let bytes = 0;
    let failure: InputError | undefined;
    let monitoring = false;
    let closed = false;
    let killTimer: ReturnType<typeof setTimeout> | undefined;
    const kill = (sig: NodeJS.Signals) => { if (child.pid) { try { process.kill(-child.pid, sig); } catch { /* already stopped */ } } };
    const terminate = (error: InputError) => {
      if (failure || closed) return;
      failure = error;
      kill('SIGTERM');
      killTimer = setTimeout(() => kill('SIGKILL'), 1000);
    };
    const abort = () => terminate(new InputError('GITHUB_CANCELLED', 'GitHub checkout cancelled'));
    signal.addEventListener('abort', abort, { once: true });
    const timeout = setTimeout(() => terminate(new InputError('GITHUB_TIMEOUT', 'GitHub checkout timed out')), operation === 'fetch' ? 120000 : 30000);
    const monitor = setInterval(() => {
      if (monitoring || failure) return;
      monitoring = true;
      void checkWorkspaceSize(context.directory).catch(error => terminate(error instanceof InputError ? error : new InputError('GITHUB_LIMIT', 'Git workspace could not be inspected'))).finally(() => { monitoring = false; });
    }, 500);
    const collect = (chunk: Buffer, stdout: boolean) => {
      bytes += chunk.length;
      if (bytes > 8 * 1024 * 1024) terminate(new InputError('GITHUB_LIMIT', 'Git output limit exceeded'));
      else if (stdout && !failure) chunks.push(chunk);
    };
    child.stdout.on('data', chunk => collect(chunk, true));
    child.stderr.on('data', chunk => collect(chunk, false));
    child.on('error', () => { failure ??= new InputError('GITHUB_FAILED', 'Git could not be started'); });
    child.on('close', code => {
      closed = true;
      clearInterval(monitor);
      clearTimeout(timeout);
      clearTimeout(killTimer);
      signal.removeEventListener('abort', abort);
      kill('SIGKILL');
      if (failure || code !== 0) reject(failure ?? new InputError('GITHUB_FAILED', operation === 'fetch' ? 'GitHub fetch failed. Check branch, repository permissions and network access.' : 'Git checkout failed'));
      else resolve(Buffer.concat(chunks).toString('utf8'));
    });
  });
};

function validateTree(tree: string) {
  if (tree && !tree.endsWith('\0')) throw new InputError('GITHUB_TREE', 'Invalid Git tree output');
  let size = 0;
  const entries = tree.split('\0').filter(Boolean);
  if (entries.length > MAX_FILES) throw new InputError('GITHUB_LIMIT', 'Git tree file count limit exceeded');
  for (const entry of entries) {
    const match = /^(100644|100755|120000|160000) (blob|commit) [a-f0-9]{40} +([0-9]+|-)\t(.+)$/s.exec(entry);
    if (!match) throw new InputError('GITHUB_TREE', 'Invalid Git tree entry');
    const [, mode, type, rawSize, path] = match;
    if (!path || path.split('/').some(part => !part || part === '..' || part === '.' || part.toLowerCase() === '.git') ||
      (mode === '160000') !== (type === 'commit')) throw new InputError('GITHUB_TREE', 'Unsafe Git tree entry');
    if (rawSize !== '-') size += Number(rawSize);
    if (!Number.isSafeInteger(size) || size > MAX_BYTES) throw new InputError('GITHUB_LIMIT', 'Git tree size limit exceeded');
  }
}

export async function withGitHubSource<T>(repository: string, branch: string, config: Config, signal: AbortSignal,
  use: (root: string, revision: string) => Promise<T>, execute: GitExecutor = runGit) {
  const approved = approvedRepository(repository, branch, config);
  return inWorkspace(async temporary => {
    const directory = await realpath(temporary);
    const checkout = join(directory, 'checkout');
    await mkdir(join(directory, 'empty-hooks'), { mode: 0o700 });
    const context: GitContext = { ...approved, directory, checkout, token: config.githubToken };
    await execute('init', context, signal);
    await execute('fetch', context, signal);
    const revision = (await execute('revision', context, signal)).trim();
    if (!/^[a-f0-9]{40}$/.test(revision)) throw new InputError('GITHUB_REVISION', 'Invalid Git commit revision');
    context.revision = revision;
    validateTree(await execute('tree', context, signal));
    await checkWorkspaceSize(directory);
    await execute('checkout', context, signal);
    await checkWorkspaceSize(directory);
    if ((await execute('head', context, signal)).trim() !== revision || await realpath(checkout) !== checkout) throw new InputError('GITHUB_REVISION', 'Git checkout revision could not be verified');
    signal.throwIfAborted();
    return use(checkout, revision);
  });
}
