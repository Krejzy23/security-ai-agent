import { spawn } from 'node:child_process';
import { mkdtemp, rm, writeFile, realpath, stat } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, isAbsolute, basename } from 'node:path';
import { InputError, projectSnapshot } from '../projects/source.js';

const AUDIT_TIMEOUT_MS = 300_000;

export class ScannerError extends Error {
  constructor(public readonly reason: 'timeout' | 'output-limit' | 'start' | 'interrupted' | 'cancelled' | 'version', timeoutMs = AUDIT_TIMEOUT_MS) {
    super({
      timeout: `Scanner exceeded its time limit (${timeoutMs / 1000} seconds)`,
      'output-limit': 'Scanner exceeded its output limit',
      start: 'Scanner process could not start',
      interrupted: 'Scanner process was interrupted',
      cancelled: 'Scan cancelled',
      version: 'Scanner version could not be determined',
    }[reason]);
  }
}

export async function trustedCli(path: string | undefined) {
  if (!path || !isAbsolute(path)) throw new InputError('SCANNER_UNAVAILABLE', 'Trusted npm CLI is not configured', 503);
  const cli = await realpath(path);
  if (basename(cli) !== 'npm-cli.js' || !(await stat(cli)).isFile()) throw new InputError('SCANNER_UNAVAILABLE', 'Trusted npm CLI is unavailable', 503);
  return cli;
}

export function executeNpm(cli: string, operation: 'version' | 'audit', cwd: string, signal: AbortSignal) {
  if (operation !== 'audit' && operation !== 'version') throw new Error('Unsupported npm operation');
  const userConfig = join(cwd, 'empty-user.npmrc');
  const globalConfig = join(cwd, 'empty-global.npmrc');
  const args = operation === 'version' ? ['--version'] : [
    'audit', '--json', '--ignore-scripts', '--package-lock-only', '--registry=https://registry.npmjs.org/',
    `--userconfig=${userConfig}`, `--globalconfig=${globalConfig}`, '--no-fund', '--no-update-notifier',
    '--fetch-retries=0', '--fetch-timeout=30000', '--audit-level=info',
  ];
  return new Promise<{ code: number; stdout: string }>((resolve, reject) => {
    if (signal.aborted) { reject(new ScannerError('cancelled')); return; }
    const child = spawn(process.execPath, [cli, ...args], {
      cwd, shell: false, stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH: '/usr/bin:/bin', HOME: cwd, TMPDIR: cwd, npm_config_cache: join(cwd, 'cache'), npm_config_userconfig: userConfig, npm_config_globalconfig: globalConfig, npm_config_ignore_scripts: 'true', npm_config_registry: 'https://registry.npmjs.org/' },
    });
    const chunks: Buffer[] = [];
    let bytes = 0;
    let failure: ScannerError | undefined;
    let killTimer: ReturnType<typeof setTimeout> | undefined;
    const terminate = (reason: ScannerError['reason']) => {
      if (failure) return;
      failure = new ScannerError(reason);
      child.kill('SIGTERM');
      killTimer = setTimeout(() => child.kill('SIGKILL'), 1000);
    };
    const abort = () => terminate('cancelled');
    const timer = setTimeout(() => terminate(operation === 'version' ? 'version' : 'timeout'), operation === 'version' ? 10000 : AUDIT_TIMEOUT_MS);
    signal.addEventListener('abort', abort, { once: true });
    const collect = (chunk: Buffer, stdout: boolean) => {
      bytes += chunk.length;
      if (bytes > 8 * 1024 * 1024) terminate('output-limit');
      else if (stdout && !failure) chunks.push(chunk);
    };
    child.stdout.on('data', chunk => collect(chunk, true));
    child.stderr.on('data', chunk => collect(chunk, false));
    child.on('error', () => { failure ??= new ScannerError('start'); });
    child.on('close', code => {
      clearTimeout(timer);
      clearTimeout(killTimer);
      signal.removeEventListener('abort', abort);
      if (failure || code === null) reject(failure ?? new ScannerError('interrupted'));
      else resolve({ code, stdout: Buffer.concat(chunks).toString('utf8') });
    });
  });
}

export async function inWorkspace<T>(run: (directory: string) => Promise<T>) {
  const directory = await mkdtemp(join(tmpdir(), 'appsec-audit-'));
  try { return await run(directory); }
  finally { await rm(directory, { recursive: true, force: true }); }
}

export async function auditProject(root: string, roots: string[], cliPath: string | undefined, signal: AbortSignal, onVersion: (version: string) => void) {
  const cli = await trustedCli(cliPath);
  const snapshot = await projectSnapshot(root, roots);
  return inWorkspace(async directory => {
    await writeFile(join(directory, 'package.json'), JSON.stringify(snapshot.manifest), { mode: 0o600, flag: 'wx' });
    await writeFile(join(directory, 'package-lock.json'), JSON.stringify(snapshot.lock), { mode: 0o600, flag: 'wx' });
    const version = await executeNpm(cli, 'version', directory, signal);
    if (version.code !== 0 || !/^\d+\.\d+\.\d+$/.test(version.stdout.trim())) throw new ScannerError('version');
    onVersion(version.stdout.trim());
    const result = await executeNpm(cli, 'audit', directory, signal);
    return { ...result, packages: snapshot.lock.packages, licenses: snapshot.licenses };
  });
}
