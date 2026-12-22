import { createHash, randomUUID } from 'node:crypto';
import { describe, expect, it, vi } from 'vitest';
import { startScanSchema } from '@appsec/shared';
import { parseConfig } from '../src/config/index.js';
import { checkDynamicDevice, runMobSfDynamic } from '../src/modules/lab/mobsf-dynamic.js';

const bytes = Buffer.from([0x50, 0x4b, 3, 4, 1]);
const target = { sha256: createHash('sha256').update(bytes).digest('hex'), packageName: 'local.appsec.fixture', activity: 'local.appsec.fixture.MainActivity' };
const hash = createHash('md5').update(bytes).digest('hex');
const identifier = 'emulator-5554';
const version = '4.7.2';
const device = { identifier, runtime: 'emulator', android_sdk: '30', version: 'v4.7.2', devices: [{ identifier, state: 'device' }], apps: [], device_packages: {} };

describe('MobSF restricted dynamic Android testing', () => {
  it('requires explicit runtime consent, an APK and a hash-pinned package activity', () => {
    const request = { projectId: randomUUID(), scanners: ['mobsf-dynamic'], labConsent: true };
    expect(startScanSchema.safeParse(request).success).toBe(false);
    expect(startScanSchema.safeParse({ ...request, activeConsent: true }).success).toBe(true);
    expect(startScanSchema.safeParse({ ...request, activeConsent: true, scanners: ['mobsf-dynamic', 'mobsf-static'] }).success).toBe(false);
    const config = (artifact: string, dynamicAndroid: unknown) => parseConfig({ APPROVED_PROJECT_ROOTS: '["/tmp/fixture"]', APPSEC_LAB_TARGETS: JSON.stringify([{ projectRoot: '/tmp/fixture', artifact, dynamicAndroid }]) });
    expect(config('fixture.apk', target).lab.targets[0]?.dynamicAndroid).toEqual(target);
    expect(() => config('fixture.ipa', target)).toThrow();
    expect(() => config('fixture.apk', { ...target, activity: 'other.package.MainActivity' })).toThrow();
    expect(() => config('fixture.apk', { ...target, packageName: 'x; shell' })).toThrow();
  });

  it('rejects multiple devices, physical devices, and changed bytes before upload', async () => {
    await expect(checkDynamicDevice(async () => ({ ...device, devices: [...device.devices, { identifier: 'other', state: 'device' }] }), identifier, version)).rejects.toThrow();
    await expect(checkDynamicDevice(async () => ({ ...device, runtime: 'physical' }), identifier, version)).rejects.toThrow();
    const call = vi.fn();
    await expect(runMobSfDynamic(call, Buffer.from('other'), target, identifier, version, AbortSignal.timeout(1000), () => {})).rejects.toThrow('APK hash');
    expect(call).not.toHaveBeenCalled();
  });

  it.each([false, true])('restricts API calls, verifies runtime observations and cleans up (failed launch: %s)', async failLaunch => {
    let scanned = false;
    const calls: string[] = [];
    const call = vi.fn(async (endpoint: string, body?: FormData | URLSearchParams) => {
      calls.push(endpoint);
      if (endpoint.startsWith('dynamic/get_apps?')) return { ...device, apps: scanned ? [{ MD5: hash, PACKAGE_NAME: target.packageName, DYNAMIC_REPORT_EXISTS: false }] : [] };
      if (endpoint === 'scans') return { count: 0 };
      if (endpoint === 'upload') return { hash, scan_type: 'apk', file_name: 'artifact.apk' };
      const params = body as URLSearchParams;
      if (endpoint === 'scan') { scanned = true; return {}; }
      if (endpoint === 'dynamic/start_analysis') {
        expect(params.get('device_mode')).toBe('rooted');
        expect(params.get('identifier')).toBe(identifier);
        expect(params.get('re_install')).toBe('0');
        return { hash, package: target.packageName, device_identifier: identifier, device_mode: 'legacy', version, activities: [target.activity], extended_adb_commands: false };
      }
      if (endpoint === 'android/start_activity') { expect(params.get('activity')).toBe(target.activity); return { status: failLaunch ? 'failed' : 'ok' }; }
      if (endpoint === 'android/adb_command') {
        if (params.get('cmd') === `shell pidof ${target.packageName}`) return { status: 'ok', message: '1234\n' };
        expect(params.get('cmd')).toBe(`shell pm uninstall ${target.packageName}`);
        return { status: 'ok', message: 'Success\n' };
      }
      if (endpoint === 'dynamic/stop_analysis') return { status: 'ok', data_collected: true };
      if (endpoint === 'dynamic/report_json') return { hash, package: target.packageName, version, screenshots: [], activity_tester: { 'screen.png': target.activity }, urls: ['SYNTHETIC_SECRET'], xml: [], sqlite: [{ file: 'private' }] };
      if (endpoint === 'delete_scan') return { deleted: 'yes' };
      throw new Error('Unexpected API');
    });
    const result = runMobSfDynamic(call, bytes, target, identifier, version, AbortSignal.timeout(1000), () => {});
    if (failLaunch) await expect(result).rejects.toThrow();
    else {
      const output = await result;
      expect(output.summary).toMatchObject({ runtimeProcesses: 1, activityLaunches: 1, runtimeScreenshots: 1, observedUrls: 1, runtimeDatabaseFiles: 1 });
      expect(output.findings).toEqual([]);
      expect(JSON.stringify(output)).not.toContain('SYNTHETIC_SECRET');
    }
    expect(calls.slice(-2)).toEqual(['android/adb_command', 'delete_scan']);
    expect(calls).toContain('dynamic/stop_analysis');
  });
});
