import { createHash } from 'node:crypto';
import { z } from 'zod';
import { InputError } from '../projects/source.js';

// Only the documented MobSF API operations below are exposed. A user or model
// cannot choose a device, APK hash, package, activity or ADB command at runtime.
type Call = (endpoint: string, body?: FormData | URLSearchParams, signal?: AbortSignal) => Promise<unknown>;
type Target = { sha256: string; packageName: string; activity: string };
const ok = z.object({ status: z.literal('ok') });
const versionMatches = (reported: string, approved: string) => reported.replace(/^v/, '') === approved;
const name = z.string().max(200).regex(/^[A-Za-z][A-Za-z0-9_]*(?:\.[A-Za-z][A-Za-z0-9_]*)+$/);
const counts = z.array(z.unknown()).max(10000);

export async function checkDynamicDevice(call: Call, identifier: string, version: string) {
  const info = z.object({
    identifier: z.string(), runtime: z.literal('emulator'), android_sdk: z.coerce.number().int().min(23).max(30), version: z.string(),
    devices: z.array(z.object({ identifier: z.string(), state: z.string() })).length(1),
    device_packages: z.record(z.string(), z.unknown()),
    apps: z.array(z.object({ MD5: z.string(), PACKAGE_NAME: z.string(), DYNAMIC_REPORT_EXISTS: z.boolean() })).max(1),
  }).parse(await call('dynamic/get_apps?' + new URLSearchParams({ identifier })));
  if (info.identifier !== identifier || info.devices[0]?.identifier !== identifier || info.devices[0]?.state !== 'device' || !versionMatches(info.version, version)) {
    throw new InputError('LAB_CONFIGURATION', 'Require one exact approved emulator and matching MobSF version');
  }
  return info;
}

export async function runMobSfDynamic(call: Call, bytes: Buffer, target: Target, identifier: string, version: string, signal: AbortSignal, onVersion: (version: string) => void) {
  signal.throwIfAborted();
  name.parse(target.packageName);
  name.parse(target.activity);
  if (!target.activity.startsWith(target.packageName + '.') || createHash('sha256').update(bytes).digest('hex') !== target.sha256) throw new InputError('LAB_NOT_APPROVED', 'The APK hash and activity must match the approved fixture', 403);
  const hash = createHash('md5').update(bytes).digest('hex');
  const initial = await checkDynamicDevice(call, identifier, version);
  if (initial.apps.length || Object.keys(initial.device_packages).length || !z.object({ count: z.literal(0) }).safeParse(await call('scans')).success) throw new Error('Use a clean dedicated MobSF runtime');
  onVersion(version);
  const params = new URLSearchParams({ hash, identifier });
  const upload = new FormData();
  upload.append('file', new Blob([new Uint8Array(bytes)]), 'artifact.apk');
  let uploaded = false, started = false, stopped = false;
  try {
    const identity = z.object({ hash: z.string(), scan_type: z.literal('apk'), file_name: z.literal('artifact.apk') }).parse(await call('upload', upload));
    uploaded = identity.hash === hash;
    if (!uploaded) throw new Error('Invalid APK upload identity');
    const staticResult = z.object({ error: z.unknown().optional() }).parse(await call('scan', new URLSearchParams({ hash })));
    if (staticResult.error !== undefined) throw new Error('MobSF static preparation failed');
    const prepared = await checkDynamicDevice(call, identifier, version);
    if (Object.keys(prepared.device_packages).length || prepared.apps.length !== 1 || prepared.apps[0]?.MD5 !== hash || prepared.apps[0].PACKAGE_NAME !== target.packageName || prepared.apps[0].DYNAMIC_REPORT_EXISTS) throw new Error('Unapproved APK package or stale report');
    started = true;
    const start = z.object({ hash: z.string(), package: z.string(), device_identifier: z.string(), device_mode: z.literal('legacy'), version: z.string(), activities: z.array(z.string()).max(1000), extended_adb_commands: z.literal(false) }).parse(await call('dynamic/start_analysis', new URLSearchParams({ hash, identifier, device_mode: 'rooted', install: '1', re_install: '0', uninstall_existing: '0', replace_existing_gadget: '0' })));
    if (start.hash !== hash || start.package !== target.packageName || start.device_identifier !== identifier || !versionMatches(start.version, version) || !start.activities.includes(target.activity)) throw new Error('Unexpected dynamic runtime identity');
    ok.parse(await call('android/start_activity', new URLSearchParams({ hash, identifier, activity: target.activity })));
    // Fixed read-only process check, never an arbitrary ADB command.
    const process = z.object({ status: z.literal('ok'), message: z.string().max(128).regex(/^\s*\d+(?:\s+\d+)*\s*$/) }).parse(await call('android/adb_command', new URLSearchParams({ identifier, cmd: `shell pidof ${target.packageName}` })));
    const processes = process.message.trim().split(/\s+/).length;
    ok.extend({ data_collected: z.literal(true) }).parse(await call('dynamic/stop_analysis', params));
    stopped = true;
    const report = z.object({ hash: z.string(), package: z.string(), version: z.string(), screenshots: z.array(z.string()).max(100), activity_tester: z.record(z.string(), z.string()), urls: counts, xml: counts, sqlite: counts }).parse(await call('dynamic/report_json', params));
    if (report.hash !== hash || report.package !== target.packageName || !versionMatches(report.version, version)) throw new Error('Unexpected dynamic report identity');
    // Runtime data are observations, not classified vulnerability findings.
    // Never persist screenshots, logcat, captured URLs or private file names.
    return { findings: [], summary: { total: 0, runtimeProcesses: processes, activityLaunches: 1, runtimeScreenshots: report.screenshots.length + Object.keys(report.activity_tester).length, observedUrls: report.urls.length, runtimeXmlFiles: report.xml.length, runtimeDatabaseFiles: report.sqlite.length } };
  } finally {
    const cleanup = AbortSignal.timeout(30000);
    if (started && !stopped) {
      ok.parse(await call('dynamic/stop_analysis', params, cleanup));
      stopped = true;
    }
    if (started && stopped) {
      z.object({ status: z.literal('ok'), message: z.string().regex(/^\s*Success\s*$/) }).parse(await call('android/adb_command', new URLSearchParams({ identifier, cmd: `shell pm uninstall ${target.packageName}` }), cleanup));
    }
    if (uploaded && (!started || stopped)) {
      z.object({ deleted: z.literal('yes') }).parse(await call('delete_scan', new URLSearchParams({ hash }), cleanup));
    }
  }
}
