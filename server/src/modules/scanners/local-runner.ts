import { spawn } from 'node:child_process';
import { realpath, stat, writeFile } from 'node:fs/promises';
import { basename, isAbsolute, join } from 'node:path';
import type { Config } from '../../config/index.js';
import { InputError, projectSnapshot } from '../projects/source.js';
import { sourceSnapshot } from '../projects/source-snapshot.js';
import { inWorkspace, ScannerError } from './runner.js';
import { semgrepRules, gitleaksRules } from './local-rules.js';
import { normalizeSemgrep, normalizeGitleaks } from './local-results.js';
import { normalizeOsv, normalizeTrivy } from './extended-results.js';

export type LocalScanner = 'semgrep' | 'gitleaks' | 'osv-scanner' | 'trivy-config';

export async function localExecutable(id: LocalScanner, config: Config) {
  const configured = { semgrep: config.semgrepCliPath, gitleaks: config.gitleaksCliPath, 'osv-scanner': config.osvCliPath, 'trivy-config': config.trivyCliPath }[id];
  if (!isAbsolute(configured)) throw new InputError('SCANNER_UNAVAILABLE', 'Scanner executable must be an absolute path');
  try {
    const path = await realpath(configured);
    if (basename(path) !== (id === 'trivy-config' ? 'trivy' : id) || !(await stat(path)).isFile()) throw new Error();
    return path;
  } catch { throw new InputError('SCANNER_UNAVAILABLE', `${id} is not installed or configured`, 503); }
}

export function localArguments(id: LocalScanner, operation: 'version' | 'scan', directory: string) {
  if (operation === 'version') return id === 'gitleaks' ? ['version'] : ['--version'];
  const target = join(directory, 'source');
  if (id === 'semgrep') return ['scan', '--config', join(directory, 'semgrep.json'), '--json', '--metrics=off',
    '--disable-version-check', '--oss-only', '--no-git-ignore', '--disable-nosem', '--no-rewrite-rule-ids', '--jobs=2', '--timeout=10', '--max-target-bytes=1048576', '--strict', target];
  if (id === 'osv-scanner') return ['scan', 'source', '--format=json', '--verbosity=error', '--no-resolve', '--no-call-analysis=go', '--all-packages', `--config=${join(directory, 'osv.toml')}`, `--lockfile=${join(directory, 'package-lock.json')}`];
  if (id === 'trivy-config') return ['config', '--config', join(directory, 'trivy.yaml'), '--ignorefile', join(directory, 'empty.ignore'), '--cache-dir', join(directory, 'cache'),
    '--module-dir', join(directory, 'empty-modules'), '--skip-check-update', '--skip-version-check', '--disable-telemetry',
    '--misconfig-scanners', 'dockerfile,kubernetes,cloudformation,azure-arm', '--include-non-failures', '--format', 'json', '--exit-code', '42', '--timeout', '100s', target];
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
        PYTHONNOUSERSITE: '1', NO_COLOR: '1', SSL_CERT_FILE: process.platform === 'linux' ? '/etc/ssl/certs/ca-certificates.crt' : '/etc/ssl/cert.pem', SEMGREP_LOG_FILE: '/dev/null' },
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
  const raw = result.stdout.trim();
  const version = id === 'osv-scanner' ? raw.match(/(?:^|\n)osv-scanner version:\s*v?(\d+\.\d+\.\d+)(?:\n|$)/i)?.[1] ?? '' :
    id === 'trivy-config' ? raw.match(/(?:^|\n)Version:\s*v?(\d+\.\d+\.\d+)(?:\n|$)/)?.[1] ?? '' : raw.replace(/^v/, '');
  const pin = { semgrep: config.semgrepVersion, gitleaks: config.gitleaksVersion, 'osv-scanner': config.osvVersion, 'trivy-config': config.trivyVersion }[id];
  const approvedMajor = { semgrep: /^1\./, gitleaks: /^8\.(?:2[4-9]|[3-9]\d)\./, 'osv-scanner': /^2\./, 'trivy-config': /^0\./ }[id];
  if (result.code !== 0 || !/^\d+\.\d+\.\d+$/.test(version) || !approvedMajor.test(version)) {
    throw new InputError('SCANNER_VERSION', `Unsupported ${id} version`, 503);
  }
  if (!pin || version !== pin) throw new InputError('SCANNER_VERSION', `Configure ${id === 'trivy-config' ? 'TRIVY' : id.toUpperCase().replaceAll('-', '_')}_VERSION=${version} to approve this scanner version`, 503);
  return { executable, version };
}

// Copy only bounded text files in the static configuration formats supported by this adapter.
export function trivySourceFile(path: string) {
  const name = basename(path);
  return !/^trivy(?:-secret)?\.ya?ml$/i.test(name) &&
    /^(?:Dockerfile(?:\.[A-Za-z0-9_-]+)?|.+\.dockerfile|.+\.ya?ml|(?:template|azuredeploy|.+\.(?:template|arm|cloudformation))\.json)$/i.test(name);
}

export async function runLocalScanner(id: LocalScanner, root: string, config: Config, runId: string, signal: AbortSignal, onVersion: (version: string) => void) {
  return inWorkspace(async directory => {
    const { executable, version } = await localVersion(id, config, directory, signal);
    onVersion(version);
    if (id === 'osv-scanner') {
      const snapshot = await projectSnapshot(root, config.approvedRoots);
      if (Object.keys(snapshot.lock.packages).length <= 1) throw new InputError('SCANNER_INCOMPATIBLE', 'No locked npm dependencies for OSV');
      await writeFile(join(directory, 'package-lock.json'), JSON.stringify(snapshot.lock), { mode: 0o600, flag: 'wx' });
      await writeFile(join(directory, 'osv.toml'), '', { mode: 0o600, flag: 'wx' });
      const result = await executeLocal(id, executable, 'scan', directory, signal);
      return normalizeOsv(result.stdout, result.code, directory, snapshot.lock.packages, runId);
    }
    const snapshot = await sourceSnapshot(root, config.approvedRoots, join(directory, 'source'), signal, id === 'trivy-config' ? trivySourceFile : undefined);
    if (id === 'trivy-config' && !snapshot.paths.size) throw new InputError('SCANNER_INCOMPATIBLE', 'No eligible Dockerfile, YAML or IaC template files');
    if (!snapshot.paths.size) throw new InputError('EMPTY_SOURCE', 'No eligible source files in snapshot');
    if (id === 'semgrep') {
      await writeFile(join(directory, 'semgrep.json'), JSON.stringify(semgrepRules), { mode: 0o600, flag: 'wx' });
    } else if (id === 'gitleaks') {
      await writeFile(join(directory, 'gitleaks.toml'), gitleaksRules, { mode: 0o600, flag: 'wx' });
      await writeFile(join(directory, 'empty.ignore'), '', { mode: 0o600, flag: 'wx' });
      // Never serialize Secret, Match, raw snippet, descriptions, commit data or raw fingerprint.
      await writeFile(join(directory, 'report.tmpl'), '[{{range $i, $f := .}}{{if $i}},{{end}}{"RuleID":{{quote $f.RuleID}},"File":{{quote $f.File}},"StartLine":{{$f.StartLine}},"StartColumn":{{$f.StartColumn}},"EndColumn":{{$f.EndColumn}}}{{end}}]', { mode: 0o600, flag: 'wx' });
    } else {
      await writeFile(join(directory, 'trivy.yaml'), '{}\n', { mode: 0o600, flag: 'wx' });
      await writeFile(join(directory, 'empty.ignore'), '', { mode: 0o600, flag: 'wx' });
    }
    const result = await executeLocal(id, executable, 'scan', directory, signal);
    const normalized = id === 'semgrep'
      ? normalizeSemgrep(result.stdout, result.code, directory, snapshot.paths, runId)
      : id === 'gitleaks' ? normalizeGitleaks(result.stdout, result.code, directory, snapshot.paths, runId)
      : normalizeTrivy(result.stdout, result.code, directory, snapshot.paths, runId);
    return { ...normalized, summary: { ...normalized.summary, snapshotFiles: snapshot.paths.size, skippedEntries: snapshot.skipped } };
  });
}
