import { spawn } from 'node:child_process';
import { realpath, stat, writeFile } from 'node:fs/promises';
import { basename, isAbsolute, join } from 'node:path';
import type { Config } from '../../config/index.js';
import { InputError } from '../projects/source.js';
import { sourceSnapshot } from '../projects/source-snapshot.js';
import { inWorkspace, ScannerError } from './runner.js';
import { semgrepRules, gitleaksRules } from './local-rules.js';
import { normalizeSemgrep, normalizeGitleaks } from './local-results.js';

export type LocalScanner = 'semgrep' | 'gitleaks';

export async function localExecutable(id: LocalScanner, config: Config) {
  const configured = id === 'semgrep' ? config.semgrepCliPath : config.gitleaksCliPath;
  if (!isAbsolute(configured)) throw new InputError('SCANNER_UNAVAILABLE', 'Scanner executable must be an absolute path');
  try {
    const path = await realpath(configured);
    if (basename(path) !== id || !(await stat(path)).isFile()) throw new Error();
    return path;
  } catch { throw new InputError('SCANNER_UNAVAILABLE', `${id} is not installed or configured`, 503); }
}

export function localArguments(id: LocalScanner, operation: 'version' | 'scan', directory: string) {
  if (operation === 'version') return id === 'semgrep' ? ['--version'] : ['version'];
  const target = join(directory, 'source');
  if (id === 'semgrep') return ['scan', '--config', join(directory, 'semgrep.json'), '--json', '--metrics=off',
    '--disable-version-check', '--oss-only', '--no-git-ignore', '--disable-nosem', '--no-rewrite-rule-ids', '--jobs=2', '--timeout=10', '--max-target-bytes=1048576', '--strict', target];
  return ['dir', target, '--config', join(directory, 'gitleaks.toml'), '--gitleaks-ignore-path', join(directory, 'empty.ignore'),
    '--ignore-gitleaks-allow', '--redact=100', '--no-banner', '--no-color', '--log-level=error',
    '--report-format=template', '--report-template', join(directory, 'report.tmpl'), '--report-path=-',
    '--exit-code=42', '--max-target-megabytes=1', '--timeout=100', '--max-decode-depth=0', '--max-archive-depth=0'];
}

export function executeLocal(id: LocalScanner, executable: string, operation: 'version' | 'scan', directory: string, signal: AbortSignal) {
  return new Promise<{ code: number; stdout: string }>((resolve, reject) => {
    if (signal.aborted) { reject(new ScannerError('cancelled')); return; }
    const child = spawn(executable, localArguments(id, operation, directory), {
      cwd: directory, shell: false, detached: true, stdio: ['ignore', 'pipe', 'pipe'],
      env: { PATH: '/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin', HOME: directory, TMPDIR: directory,
        XDG_CONFIG_HOME: directory, XDG_CACHE_HOME: directory, SEMGREP_SEND_METRICS: 'off', SEMGREP_ENABLE_VERSION_CHECK: '0',
        PYTHONNOUSERSITE: '1', NO_COLOR: '1', SSL_CERT_FILE: '/etc/ssl/cert.pem', SEMGREP_LOG_FILE: '/dev/null' },
    });
    const output: Buffer[] = [];
    let bytes = 0;
    let failure: ScannerError | undefined;
    let killTimer: ReturnType<typeof setTimeout> | undefined;
    function kill(signal: NodeJS.Signals) {
      if (child.pid) { try { process.kill(-child.pid, signal); } catch { /* process already ended */ } }
    }
    function terminate(reason: ScannerError['reason']) {
      if (failure) return;
      failure = new ScannerError(reason, operation === 'version' ? 10000 : 120000);
      kill('SIGTERM');
      killTimer = setTimeout(() => kill('SIGKILL'), 1000);
    }
    const abort = () => terminate('cancelled');
    signal.addEventListener('abort', abort, { once: true });
    const timer = setTimeout(() => terminate('timeout'), operation === 'version' ? 10000 : 120000);
    function collect(chunk: Buffer, stdout: boolean) {
      bytes += chunk.length;
      if (bytes > 8 * 1024 * 1024) terminate('output-limit');
      else if (stdout && !failure) output.push(chunk);
    }
    child.stdout.on('data', chunk => collect(chunk, true));
    child.stderr.on('data', chunk => collect(chunk, false));
    child.on('error', () => { failure ??= new ScannerError('start'); });
    child.on('close', code => {
      clearTimeout(timer);
      clearTimeout(killTimer);
      // Kill any descendants that survived termination of the scanner.
      kill('SIGKILL');
      signal.removeEventListener('abort', abort);
      if (failure || code === null) reject(failure ?? new ScannerError('interrupted'));
      else resolve({ code, stdout: Buffer.concat(output).toString('utf8') });
    });
  });
}

export async function localVersion(id: LocalScanner, config: Config, directory: string, signal: AbortSignal) {
  const executable = await localExecutable(id, config);
  const result = await executeLocal(id, executable, 'version', directory, signal);
  const version = result.stdout.trim().replace(/^v/, '');
  const pin = id === 'semgrep' ? config.semgrepVersion : config.gitleaksVersion;
  if (result.code !== 0 || !/^\d+\.\d+\.\d+$/.test(version) || (id === 'semgrep' ? !version.startsWith('1.') : !/^8\.(?:2[4-9]|[3-9]\d)\./.test(version))) {
    throw new InputError('SCANNER_VERSION', `Unsupported ${id} version`, 503);
  }
  if (!pin || version !== pin) throw new InputError('SCANNER_VERSION', `Configure ${id.toUpperCase()}_VERSION=${version} to approve this scanner version`, 503);
  return { executable, version };
}

export async function runLocalScanner(id: LocalScanner, root: string, config: Config, runId: string, signal: AbortSignal, onVersion: (version: string) => void) {
  return inWorkspace(async directory => {
    const { executable, version } = await localVersion(id, config, directory, signal);
    onVersion(version);
    const snapshot = await sourceSnapshot(root, config.approvedRoots, join(directory, 'source'), signal);
    if (!snapshot.paths.size) throw new InputError('EMPTY_SOURCE', 'No eligible source files in snapshot');
    if (id === 'semgrep') {
      await writeFile(join(directory, 'semgrep.json'), JSON.stringify(semgrepRules), { mode: 0o600, flag: 'wx' });
    } else {
      await writeFile(join(directory, 'gitleaks.toml'), gitleaksRules, { mode: 0o600, flag: 'wx' });
      await writeFile(join(directory, 'empty.ignore'), '', { mode: 0o600, flag: 'wx' });
      // Never serialize Secret, Match, raw snippet, descriptions, commit data or raw fingerprint.
      await writeFile(join(directory, 'report.tmpl'), '[{{range $i, $f := .}}{{if $i}},{{end}}{"RuleID":{{quote $f.RuleID}},"File":{{quote $f.File}},"StartLine":{{$f.StartLine}},"StartColumn":{{$f.StartColumn}},"EndColumn":{{$f.EndColumn}}}{{end}}]', { mode: 0o600, flag: 'wx' });
    }
    const result = await executeLocal(id, executable, 'scan', directory, signal);
    const normalized = id === 'semgrep'
      ? normalizeSemgrep(result.stdout, result.code, directory, snapshot.paths, runId)
      : normalizeGitleaks(result.stdout, result.code, directory, snapshot.paths, runId);
    return { ...normalized, summary: { ...normalized.summary, snapshotFiles: snapshot.paths.size, skippedEntries: snapshot.skipped } };
  });
}
