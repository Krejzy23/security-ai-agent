import { createHash, randomUUID } from 'node:crypto';
import { constants } from 'node:fs';
import { mkdir, mkdtemp, open, realpath, rm, stat, writeFile } from 'node:fs/promises';
import { basename, isAbsolute, join } from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { remoteZapInputSchema, type LabScannerId, type ZapSession } from '@appsec/shared';
import type { Config } from '../../config/index.js';
import { approvedProject, InputError, projectSnapshot } from '../projects/source.js';
import { inWorkspace } from '../scanners/runner.js';
import { runMobSfDynamic, checkDynamicDevice } from './mobsf-dynamic.js';
import { runZapCrawl, runZapActive } from './zap-extended.js';
import { capturePublicResponse, responseHar } from './remote-zap.js';
import { normalizeExpoDoctor, normalizeMobSf, normalizeZap, validateZapHistory } from './results.js';

const execute = promisify(execFile);
const MAX_RESPONSE = 8 * 1024 * 1024;
const MAX_ARTIFACT = 64 * 1024 * 1024;
type Service = Config['lab']['zap'];

export function labTarget(config: Config, root: string, id: LabScannerId) {
  const target = config.lab.targets.find(item => item.projectRoot === root);
  if (!config.approvedRoots.includes(root) || !target || !(id === 'zap-passive' ? target.zapUrl : id === 'zap-crawl' ? target.zapCrawlUrls : id === 'zap-active' ? target.zapActiveUrl && target.zapActiveIsolated : id === 'mobsf-static' ? target.artifact : id === 'mobsf-dynamic' ? target.dynamicAndroid && target.artifact?.endsWith('.apk') && config.lab.mobsf.dynamicIsolated && config.lab.mobsf.dynamicDevice : target.expo)) {
    throw new InputError('LAB_NOT_APPROVED', 'Configure this exact project and lab target in APPSEC_LAB_TARGETS', 403);
  }
  return target;
}
function serviceConfig(service: Service) {
  if (!service.url || !service.key || !service.version) throw new InputError('SCANNER_UNAVAILABLE', 'Configure the isolated local service, API key and exact version', 503);
  return { url: service.url, key: service.key, version: service.version };
}
async function requestJson(url: string, keyHeader: string, key: string, signal: AbortSignal, body?: FormData | URLSearchParams) {
  signal.throwIfAborted();
  const response = await fetch(url, { method: body ? 'POST' : 'GET', headers: { [keyHeader]: key, ...(body instanceof URLSearchParams && keyHeader === 'X-ZAP-API-Key' ? { 'Content-Type': 'application/x-www-form-urlencoded' } : {}) }, body, redirect: 'error', signal });
  if (!response.ok || !response.body) { await response.body?.cancel(); throw new Error('Lab service request failed'); }
  const reader = response.body.getReader();
  const chunks: Buffer[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RESPONSE) throw new Error('Lab response limit exceeded');
      chunks.push(Buffer.from(value));
    }
  } finally { await reader.cancel().catch(() => undefined); }
  signal.throwIfAborted();
  return JSON.parse(Buffer.concat(chunks).toString('utf8')) as unknown;
}
function zapCall(service: ReturnType<typeof serviceConfig>, endpoint: string, signal: AbortSignal, params: Record<string, string> = {}) {
  const query = new URLSearchParams(params);
  return requestJson(`${service.url}/JSON/${endpoint}/?${query}`, 'X-ZAP-API-Key', service.key, signal);
}
const count = z.string().regex(/^\d{1,8}$/).transform(Number);
async function zapVersion(service: ReturnType<typeof serviceConfig>, signal: AbortSignal) {
  const { version } = z.object({ version: z.string() }).parse(await zapCall(service, 'core/view/version', signal));
  if (version !== service.version) throw new InputError('SCANNER_VERSION', 'ZAP version does not match the approved version');
  return version;
}
async function inspectZapSession(service: ReturnType<typeof serviceConfig>, signal: AbortSignal): Promise<ZapSession> {
  const messages = z.object({ numberOfMessages: count }).parse(await zapCall(service, 'core/view/numberOfMessages', signal)).numberOfMessages;
  const pendingPassive = z.object({ recordsToScan: count }).parse(await zapCall(service, 'pscan/view/recordsToScan', signal)).recordsToScan;
  const scanStates = z.object({ scans: z.array(z.object({ state: z.string() })).max(1000) });
  const active = scanStates.parse(await zapCall(service, 'ascan/view/scans', signal)).scans;
  const spider = scanStates.parse(await zapCall(service, 'spider/view/scans', signal)).scans;
  const ajax = z.object({ status: z.string() }).parse(await zapCall(service, 'ajaxSpider/view/status', signal));
  const mode = z.object({ mode: z.string() }).parse(await zapCall(service, 'core/view/mode', signal)).mode;
  const busy = pendingPassive > 0 || [...active, ...spider].some(scan => !['FINISHED', 'STOPPED'].includes(scan.state.toUpperCase())) ||
    ajax.status.toLowerCase() !== 'stopped' || mode === 'attack';
  return { messages, pendingPassive, busy, ready: !busy && messages === 0 && active.length === 0 && spider.length === 0 };
}

export async function zapSessionStatus(config: Config) {
  const service = serviceConfig(config.lab.zap);
  const signal = AbortSignal.timeout(10000);
  await zapVersion(service, signal);
  return inspectZapSession(service, signal);
}

export async function resetZapSession(config: Config) {
  const service = serviceConfig(config.lab.zap);
  const signal = AbortSignal.timeout(30000);
  await zapVersion(service, signal);
  const before = await inspectZapSession(service, signal);
  if (before.busy) throw new InputError('LAB_BUSY', 'Wait for ZAP activity to finish and disable attack mode before resetting', 409);
  if (before.ready) return before;
  const reset = await zapCall(service, 'core/action/newSession', signal, { name: '', overwrite: 'false' });
  if (!z.object({ Result: z.literal('OK') }).safeParse(reset).success) throw new InputError('LAB_RESET_FAILED', 'ZAP did not confirm the session reset', 502);
  const after = await inspectZapSession(service, signal);
  if (!after.ready) throw new InputError('LAB_RESET_FAILED', 'ZAP did not return a fresh idle session', 502);
  return after;
}
async function requireRemoteImport(service: ReturnType<typeof serviceConfig>, signal: AbortSignal) {
  const addons = z.object({ installedAddons: z.array(z.object({ id: z.string(), version: z.string() })).max(2000) })
    .parse(await zapCall(service, 'autoupdate/view/installedAddons', signal));
  if (!addons.installedAddons.some(addon => addon.id === 'exim' && addon.version === '0.22.0')) {
    throw new InputError('LAB_CONFIGURATION', 'Remote ZAP requires the approved Import/Export add-on 0.22.0');
  }
}

async function importRemoteResponse(service: ReturnType<typeof serviceConfig>, target: string, signal: AbortSignal, capture: typeof capturePublicResponse) {
  const response = await capture(target, signal);
  const har = responseHar(target, response);
  const imported = await requestJson(`${service.url}/JSON/exim/action/importHar/`, 'X-ZAP-API-Key', service.key, signal,
    new URLSearchParams({ data: har, sendRequests: 'false', maxMessages: '1' }));
  if (!z.object({ Result: z.literal('OK') }).safeParse(imported).success) throw new Error('ZAP HAR import failed');
}

async function zapScan(config: Config, target: string, runId: string, signal: AbortSignal, onVersion: (version: string) => void, remoteCapture?: typeof capturePublicResponse) {
  const service = serviceConfig(config.lab.zap);
  onVersion(await zapVersion(service, signal));
  const messages = () => zapCall(service, 'core/view/numberOfMessages', signal).then(value => z.object({ numberOfMessages: count }).parse(value).numberOfMessages);
  const queued = () => zapCall(service, 'pscan/view/recordsToScan', signal).then(value => z.object({ recordsToScan: count }).parse(value).recordsToScan);
  if (await messages() !== 0 || await queued() !== 0) throw new InputError('LAB_BUSY', 'Use a fresh dedicated ZAP session for each audit. Reset the ZAP session in Testing Lab before retrying.');
  const { scanners } = z.object({ scanners: z.array(z.object({ enabled: z.union([z.boolean(), z.enum(['true', 'false'])]) })).max(2000) }).parse(await zapCall(service, 'pscan/view/scanners', signal));
  const enabled = scanners.filter(scanner => scanner.enabled === true || scanner.enabled === 'true').length;
  const { scanOnlyInScope } = z.object({ scanOnlyInScope: z.union([z.boolean(), z.enum(['true', 'false'])]) }).parse(await zapCall(service, 'pscan/view/scanOnlyInScope', signal));
  if (!enabled || scanOnlyInScope === true || scanOnlyInScope === 'true') throw new InputError('LAB_CONFIGURATION', 'Enable passive rules and disable scope-only filtering in the dedicated ZAP session');
  if (remoteCapture) {
    await requireRemoteImport(service, signal);
    await importRemoteResponse(service, target, signal, remoteCapture);
  } else {
    // One exact URL; no spider, active scan, redirects, or user-supplied request payload.
    const accessed = await zapCall(service, 'core/action/accessUrl', signal, { url: target, followRedirects: 'false' });
    if (!z.union([z.array(z.unknown()).min(1), z.object({ accessUrl: z.array(z.unknown()).min(1) })]).safeParse(accessed).success) throw new Error('ZAP request did not complete');
  }
  while (await queued() > 0) await delay(500, undefined, { signal });
  const historyCount = await messages();
  if (historyCount < 1 || historyCount > 2) throw new Error('Unexpected ZAP traffic count');
  const history = validateZapHistory(await zapCall(service, 'core/view/messages', signal, { start: '0', count: '3' }), target, historyCount);
  const params = { baseurl: target };
  const expected = z.object({ numberOfAlerts: count }).parse(await zapCall(service, 'alert/view/numberOfAlerts', signal, params)).numberOfAlerts;
  if (expected > 2000) throw new Error('ZAP alert limit exceeded');
  const data = await zapCall(service, 'alert/view/alerts', signal, { ...params, start: '0', count: '2000' });
  if (z.object({ alerts: z.array(z.unknown()) }).parse(data).alerts.length !== expected || await messages() !== historyCount || await queued() !== 0) throw new Error('Incomplete ZAP coverage');
  const normalized = normalizeZap(data, target, runId);
  return { ...normalized, summary: { ...normalized.summary, ...history, enabledRules: enabled, ...(remoteCapture ? { remotePassive: 1 } : {}) } };
}
export async function runRemoteZap(config: Config, target: string, runId: string, cancellation: AbortSignal, onVersion: (version: string) => void, capture = capturePublicResponse) {
  const signal = AbortSignal.any([cancellation, AbortSignal.timeout(180000)]);
  return zapScan(config, target, runId, signal, onVersion, capture);
}
export async function runRemoteZapCrawl(config: Config, seed: string, scope: string[], runId: string, cancellation: AbortSignal, onVersion: (version: string) => void, capture = capturePublicResponse) {
  const approved = remoteZapInputSchema.parse({ url: seed, authorized: true, crawlUrls: scope });
  const signal = AbortSignal.any([cancellation, AbortSignal.timeout(180000)]);
  const service = serviceConfig(config.lab.zap);
  onVersion(await zapVersion(service, signal));
  await requireRemoteImport(service, signal);
  const approvedUrls = approved.crawlUrls;
  if (!approvedUrls) throw new InputError('LAB_NOT_APPROVED', 'Remote crawl requires an approved page list');
  const allowed = new Set(approvedUrls);
  const call = (endpoint: string, params: Record<string, string> = {}, requestSignal = signal) => zapCall(service, endpoint, requestSignal, params);
  const result = await runZapCrawl(call, approved.url, approvedUrls, runId, signal, async url => {
    if (!allowed.has(url)) throw new InputError('LAB_NOT_APPROVED', 'Remote crawl URL is not approved', 403);
    await importRemoteResponse(service, url, signal, capture);
  });
  return { ...result, summary: { ...result.summary, remotePassive: 1, remoteCrawl: 1 } };
}
export async function readArtifact(root: string, relative: string, signal: AbortSignal) {
  if (!/^(?:[A-Za-z0-9._-]+\/)*[A-Za-z0-9._-]+\.(?:apk|ipa)$/.test(relative) || relative.split('/').some(part => part === '.' || part === '..')) throw new InputError('INVALID_ARTIFACT', 'Invalid artifact path');
  const path = join(root, relative);
  if (await realpath(path) !== path) throw new InputError('INVALID_ARTIFACT', 'Artifact must be a regular file without symlinks');
  const file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
  try {
    const info = await file.stat();
    if (!info.isFile() || info.nlink !== 1 || info.size < 4 || info.size > MAX_ARTIFACT) throw new InputError('INVALID_ARTIFACT', 'Artifact must be a regular APK or IPA up to 64 MiB');
    const bytes = Buffer.alloc(info.size + 1);
    const { bytesRead } = await file.read(bytes, 0, bytes.length, 0);
    signal.throwIfAborted();
    if (bytesRead !== info.size || await realpath(path) !== path || !bytes.subarray(0, 4).equals(Buffer.from([0x50, 0x4b, 0x03, 0x04]))) throw new InputError('INVALID_ARTIFACT', 'Artifact changed or has an invalid ZIP signature');
    return bytes.subarray(0, bytesRead);
  } finally { await file.close(); }
}
async function mobsfScan(config: Config, root: string, relative: string, runId: string, signal: AbortSignal, onVersion: (version: string) => void) {
  const service = serviceConfig(config.lab.mobsf);
  const call = (path: string, body?: FormData | URLSearchParams, requestSignal = signal) => requestJson(`${service.url}/api/v1/${path}`, 'Authorization', service.key, requestSignal, body);
  const bytes = await readArtifact(root, relative, signal);
  const hash = createHash('md5').update(bytes).digest('hex');
  const sha256 = createHash('sha256').update(bytes).digest('hex');
  const extension = relative.endsWith('.apk') ? 'apk' : 'ipa';
  const recent = z.object({ count: z.number().int().nonnegative() }).parse(await call('scans'));
  if (recent.count !== 0) throw new InputError('LAB_BUSY', 'Use a fresh dedicated MobSF instance for each audit');
  const upload = new FormData();
  upload.append('file', new Blob([new Uint8Array(bytes)]), `artifact.${extension}`);
  let uploaded = false;
  async function cleanup() {
    const removed = z.object({ deleted: z.string() }).parse(await call('delete_scan', new URLSearchParams({ hash }), AbortSignal.timeout(10000)));
    if (removed.deleted !== 'yes') throw new Error('MobSF cleanup failed');
  }
  try {
    const response = z.object({ hash: z.string(), scan_type: z.string(), file_name: z.string() }).parse(await call('upload', upload));
    uploaded = response.hash === hash;
    if (!uploaded || response.scan_type !== extension || response.file_name !== `artifact.${extension}`) throw new Error('Invalid MobSF artifact identity');
    const params = new URLSearchParams({ hash });
    const scanned = z.object({ error: z.unknown().optional() }).parse(await call('scan', params));
    if (scanned.error !== undefined) throw new Error('MobSF analysis failed');
    const result = normalizeMobSf(await call('scorecard', params), service.version, sha256, runId);
    onVersion(service.version);
    return result;
  } finally {
    if (uploaded && !signal.aborted) await cleanup();
  }
}
async function dockerPath(config: Config) {
  const path = config.lab.expo.dockerPath;
  if (!config.lab.expo.image || !config.lab.expo.version || !isAbsolute(path)) throw new InputError('SCANNER_UNAVAILABLE', 'Configure a trusted digest-pinned Expo Doctor image and Docker CLI');
  try {
    const canonical = await realpath(path);
    if (basename(canonical) !== 'docker' || !(await stat(canonical)).isFile()) throw new Error();
    return canonical;
  } catch { throw new InputError('SCANNER_UNAVAILABLE', 'Docker CLI is unavailable'); }
}
export function dockerCreateArgs(image: string, name: string, directory?: string, socketPath = '/var/run/docker.sock') {
  return ['--host', `unix://${socketPath}`, 'create', '--pull=never', '--name', name, '--network=none',
    '--read-only', '--no-healthcheck', '--log-driver=none', '--cap-drop=ALL', '--security-opt=no-new-privileges', '--pids-limit=128', '--memory=512m', '--memory-swap=512m', '--cpus=1',
    '--user=1000:1000', '--tmpfs', '/tmp:rw,noexec,nosuid,size=64m', '--env', 'HOME=/tmp', '--env', 'CI=1',
    '--env', 'EXPO_OFFLINE=1', '--env', 'EXPO_NO_TELEMETRY=1', '--env', 'npm_config_offline=true',
    ...(directory ? ['--mount', `type=bind,src=${directory},dst=/project,readonly`, '--workdir', '/project'] : []),
    '--entrypoint', 'expo-doctor', image, ...(directory ? ['/project'] : ['--version'])];
}
async function dockerDoctor(config: Config, signal: AbortSignal, directory?: string) {
  const executable = await dockerPath(config);
  const name = `appsec-expo-${randomUUID()}`;
  const options = { cwd: '/private/tmp', env: { PATH: '/usr/bin:/bin', HOME: '/private/tmp' }, timeout: 120000, maxBuffer: 1024 * 1024 };
  const socket = `unix://${config.lab.expo.socketPath}`;
  const args = dockerCreateArgs(config.lab.expo.image!, name, directory, config.lab.expo.socketPath);
  signal.throwIfAborted();
  // Create first so cancellation of the attached client cannot leave an unknown running container.
  await execute(executable, args, { ...options, timeout: 10000 });
  async function cleanup() {
    await execute(executable, ['--host', socket, 'rm', '-f', '-v', name], { ...options, timeout: 10000 });
  }
  try {
    signal.throwIfAborted();
    try {
      const result = await execute(executable, ['--host', socket, 'start', '--attach', name], { ...options, signal });
      return { code: 0, stdout: result.stdout + '\n' + result.stderr };
    } catch (error) {
      const failure = error as { code?: unknown; stdout?: unknown; stderr?: unknown };
      if (!signal.aborted && failure.code === 1 && typeof failure.stdout === 'string') {
        return { code: 1, stdout: failure.stdout + '\n' + (typeof failure.stderr === 'string' ? failure.stderr : '') };
      }
    }
    // Keep raw container output out of the error chain.
    throw new Error('Expo Doctor container execution failed');
  } finally { await cleanup(); }
}
async function expoVersion(config: Config, signal: AbortSignal) {
  const result = await dockerDoctor(config, signal);
  if (result.code !== 0 || result.stdout.trim() !== config.lab.expo.version) throw new InputError('SCANNER_VERSION', 'Expo Doctor image version does not match the approved version');
  return config.lab.expo.version!;
}
async function expoScan(config: Config, root: string, signal: AbortSignal, onVersion: (version: string) => void) {
  const snapshot = await projectSnapshot(root, config.approvedRoots);
  if (!snapshot.manifest.dependencies?.expo && !snapshot.manifest.devDependencies?.expo) throw new InputError('SCANNER_INCOMPATIBLE', 'No Expo dependency in validated npm manifest');
  const lockedExpo = snapshot.lock.packages['node_modules/expo']?.version;
  if (!config.lab.expo.sdkVersion || lockedExpo !== config.lab.expo.sdkVersion) throw new InputError('SCANNER_INCOMPATIBLE', 'The approved Expo Doctor image must contain the exact locked Expo SDK version');
  onVersion(await expoVersion(config, signal));
  const run = async (directory: string) => {
    const source = join(directory, 'manifest');
    await mkdir(source, { mode: 0o755 });
    await writeFile(join(source, 'package.json'), JSON.stringify(snapshot.manifest), { mode: 0o444, flag: 'wx' });
    await writeFile(join(source, 'package-lock.json'), JSON.stringify(snapshot.lock), { mode: 0o444, flag: 'wx' });
    const output = await dockerDoctor(config, signal, source);
    return normalizeExpoDoctor(output.stdout, output.code);
  };
  if (!config.lab.expo.snapshotRoot) return inWorkspace(run);
  const rootPath = config.lab.expo.snapshotRoot;
  if (!isAbsolute(rootPath) || rootPath.includes(',') || await realpath(rootPath) !== rootPath || !(await stat(rootPath)).isDirectory()) throw new InputError('SCANNER_UNAVAILABLE', 'Expo snapshot root must be a canonical private directory');
  const workspace = await mkdtemp(join(rootPath, 'doctor-'));
  try { return await run(workspace); } finally { await rm(workspace, { recursive: true, force: true }); }
}
export async function labAvailability(id: LabScannerId, config: Config) {
  const signal = AbortSignal.timeout(10000);
  if (id === 'zap-passive' || id === 'zap-crawl' || id === 'zap-active') return zapVersion(serviceConfig(config.lab.zap), signal);
  if (id === 'expo-doctor') return expoVersion(config, signal);
  const service = serviceConfig(config.lab.mobsf);
  if (id === 'mobsf-dynamic') {
    if (!config.lab.mobsf.dynamicIsolated || !config.lab.mobsf.dynamicDevice) throw new InputError('SCANNER_UNAVAILABLE', 'Configure and verify a dedicated isolated Android emulator');
    const call = (path: string, body?: FormData | URLSearchParams, requestSignal = signal) => requestJson(`${service.url}/api/v1/${path}`, 'Authorization', service.key, requestSignal, body);
    const device = await checkDynamicDevice(call, config.lab.mobsf.dynamicDevice, service.version);
    if (device.apps.length || Object.keys(device.device_packages).length) throw new InputError('LAB_BUSY', 'Reset the disposable emulator and MobSF service before another test');
    return service.version;
  }
  z.object({ count: z.number().int().nonnegative() }).parse(await requestJson(`${service.url}/api/v1/scans`, 'Authorization', service.key, signal));
  // The actual version is checked against the scorecard before any result is saved.
  return service.version;
}
export async function runLabScanner(id: LabScannerId, root: string, config: Config, runId: string, cancellation: AbortSignal, onVersion: (version: string) => void) {
  cancellation.throwIfAborted();
  await approvedProject(root, config.approvedRoots);
  const target = labTarget(config, root, id);
  const signal = AbortSignal.any([cancellation, AbortSignal.timeout(id === 'mobsf-dynamic' ? 360000 : 180000)]);
  if (id === 'zap-passive') return zapScan(config, target.zapUrl!, runId, signal, onVersion);
  if (id === 'zap-crawl' || id === 'zap-active') {
    const service = serviceConfig(config.lab.zap);
    onVersion(await zapVersion(service, signal));
    const call = (endpoint: string, params: Record<string, string> = {}, requestSignal = signal) => zapCall(service, endpoint, requestSignal, params);
    return id === 'zap-crawl' ? runZapCrawl(call, target.zapUrl!, target.zapCrawlUrls!, runId, signal) : runZapActive(call, target.zapActiveUrl!, runId, signal);
  }
  if (id === 'mobsf-dynamic') {
    const service = serviceConfig(config.lab.mobsf);
    const call = (path: string, body?: FormData | URLSearchParams, requestSignal = signal) => requestJson(`${service.url}/api/v1/${path}`, 'Authorization', service.key, requestSignal, body);
    const bytes = await readArtifact(root, target.artifact!, signal);
    return runMobSfDynamic(call, bytes, target.dynamicAndroid!, config.lab.mobsf.dynamicDevice!, service.version, signal, onVersion);
  }
  if (id === 'mobsf-static') return mobsfScan(config, root, target.artifact!, runId, signal, onVersion);
  return expoScan(config, root, signal, onVersion);
}
