import { afterEach, describe, expect, it, vi } from 'vitest';
import { mkdtemp, realpath, rm, symlink, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { randomUUID, createHash } from 'node:crypto';
import { openDatabase } from '../src/db/client.js';
import { applyMigrations } from '../src/db/migration.js';
import { projects } from '../src/db/schema/index.js';
import { ScanService } from '../src/modules/scans/service.js';
import { ReportService, renderMarkdown } from '../src/modules/reports/service.js';
import { findingZapDetails } from '../src/modules/lab/zap-details.js';
import { startScanSchema } from '@appsec/shared';
import { parseConfig } from '../src/config/index.js';
import { dockerCreateArgs, labTarget, readArtifact, runLabScanner, zapSessionStatus, resetZapSession } from '../src/modules/lab/runner.js';
import { normalizeExpoDoctor, normalizeMobSf, normalizeZap, validateZapHistory } from '../src/modules/lab/results.js';

const projectId = randomUUID();
const target = 'http://127.0.0.1:9191/test';
const signal = () => new AbortController().signal;
const json = (value: unknown) => new Response(JSON.stringify(value), { headers: { 'Content-Type': 'application/json' } });
async function withRoot<T>(test: (root: string) => Promise<T>) {
  const root = await realpath(await mkdtemp(join(tmpdir(), 'appsec-lab-test-')));
  try { return await test(root); } finally { await rm(root, { recursive: true, force: true }); }
}
function config(root: string, artifact = 'app.apk') {
  return parseConfig({
    APPROVED_PROJECT_ROOTS: JSON.stringify([root]), APPSEC_LAB_TARGETS: JSON.stringify([{ projectRoot: root, zapUrl: target, artifact, expo: true }]),
    ZAP_API_URL: 'http://127.0.0.1:9192', ZAP_API_KEY: 'synthetic-zap-key', ZAP_VERSION: '2.16.1',
    MOBSF_API_URL: 'http://127.0.0.1:9193', MOBSF_API_KEY: 'synthetic-mobsf-key', MOBSF_VERSION: '4.3.0',
  });
}
afterEach(() => vi.unstubAllGlobals());

describe('isolated testing lab', () => {
  it('requires a separate authorized lab run and rejects arbitrary target values', () => {
    for (const id of ['zap-passive', 'mobsf-static', 'expo-doctor']) {
      expect(startScanSchema.safeParse({ projectId, scanners: [id] }).success).toBe(false);
      expect(startScanSchema.safeParse({ projectId, scanners: [id], labConsent: true }).success).toBe(true);
      expect(startScanSchema.safeParse({ projectId, scanners: [id, 'semgrep'], labConsent: true }).success).toBe(false);
      expect(startScanSchema.safeParse({ projectId, scanners: [id], labConsent: true, url: target }).success).toBe(false);
      expect(startScanSchema.safeParse({ projectId, scanners: [id], labConsent: true, githubConsent: true }).success).toBe(false);
    }
    expect(() => parseConfig({ ZAP_API_URL: 'https://example.test:9192' })).toThrow();
    for (const url of ['http://localhost:9191/', 'http://127.0.0.1:4317/', 'http://127.0.0.1:9191/../admin', 'http://127.0.0.1:9191/?secret=x']) {
      expect(() => parseConfig({ APPROVED_PROJECT_ROOTS: '["/tmp/test"]', APPSEC_LAB_TARGETS: JSON.stringify([{ projectRoot: '/tmp/test', zapUrl: url }]) })).toThrow();
    }
    const browser = parseConfig({ APPSEC_ASSET_APPROVALS: 'true',
      APPSEC_LAB_TARGETS: JSON.stringify([{ projectRoot: '/tmp/test', expo: true }]) });
    expect(() => labTarget(browser, '/tmp/test', 'expo-doctor')).toThrow('exact project');
    expect(labTarget({ ...browser, approvedRoots: ['/tmp/test'] }, '/tmp/test', 'expo-doctor').expo).toBe(true);
    expect(() => labTarget(config('/tmp/test'), '/tmp/other', 'zap-passive')).toThrow('exact project');
  });

  it('resets only an idle dedicated ZAP session and verifies that the session is fresh', async () => {
    let messages = 2;
    let pending = 0;
    let active = false;
    let resets = 0;
    vi.stubGlobal('fetch', vi.fn(async (value: string, init: RequestInit) => {
      const url = new URL(value);
      expect(url.origin).toBe('http://127.0.0.1:9192');
      expect(init.redirect).toBe('error');
      if (url.pathname.endsWith('/version/')) return json({ version: '2.16.1' });
      if (url.pathname.endsWith('/numberOfMessages/')) return json({ numberOfMessages: String(messages) });
      if (url.pathname.endsWith('/recordsToScan/')) return json({ recordsToScan: String(pending) });
      if (url.pathname.includes('/ascan/view/scans/')) return json({ scans: active ? [{ state: 'RUNNING' }] : [] });
      if (url.pathname.includes('/spider/view/scans/')) return json({ scans: [] });
      if (url.pathname.includes('/ajaxSpider/view/status/')) return json({ status: 'stopped' });
      if (url.pathname.endsWith('/mode/')) return json({ mode: 'standard' });
      if (url.pathname.endsWith('/newSession/')) {
        expect(url.searchParams.get('name')).toBe('');
        expect(url.searchParams.get('overwrite')).toBe('false');
        resets++;
        messages = 0;
        return json({ Result: 'OK' });
      }
      throw new Error('unexpected ZAP API');
    }));
    const settings = config('/tmp/test');
    expect(await zapSessionStatus(settings)).toEqual({ messages: 2, pendingPassive: 0, busy: false, ready: false });
    pending = 1;
    await expect(resetZapSession(settings)).rejects.toThrow('Wait for ZAP activity');
    pending = 0;
    active = true;
    await expect(resetZapSession(settings)).rejects.toThrow('Wait for ZAP activity');
    expect(resets).toBe(0);
    active = false;
    expect(await resetZapSession(settings)).toEqual({ messages: 0, pendingPassive: 0, busy: false, ready: true });
    expect(await resetZapSession(settings)).toMatchObject({ ready: true });
    expect(resets).toBe(1);
  });

  it('serializes a confirmed reset with queued AppSec scans and refuses concurrent resets', async () => withRoot(async root => {
    const database = openDatabase(':memory:');
    applyMigrations(database);
    const id = randomUUID();
    const now = new Date().toISOString();
    database.db.insert(projects).values({ id, name: 'Lab fixture', sourceType: 'local', sourceReference: root, createdAt: now, updatedAt: now }).run();
    const adapter = vi.fn<typeof runLabScanner>(async (_id, _root, _config, runId, _signal, version) => {
      version('2.16.1');
      const normalized = normalizeZap({ alerts: [{ pluginId: '10038', url: target, risk: 'Medium' }] }, target, runId);
      return { ...normalized, summary: { ...normalized.summary, enabledRules: 1, syntheticHistoryEntries: 1 } };
    });
    let finishReset!: (value: Awaited<ReturnType<typeof resetZapSession>>) => void;
    const reset = vi.fn<typeof resetZapSession>(() => new Promise(resolve => { finishReset = resolve; }));
    const service = new ScanService(database, config(root), undefined, undefined, undefined, adapter, undefined, reset);
    try {
      const resetting = service.resetZapLab();
      await expect(service.resetZapLab()).rejects.toThrow('Wait for all AppSec scans');
      const scan = await service.start(id, ['zap-passive'], undefined, false, true);
      expect(service.get(scan).status).toBe('queued');
      expect(adapter).not.toHaveBeenCalled();
      finishReset({ messages: 0, pendingPassive: 0, busy: false, ready: true });
      expect(await resetting).toMatchObject({ ready: true });
      await vi.waitFor(() => expect(service.get(scan).status).toBe('completed'));
      expect(adapter).toHaveBeenCalledOnce();
    } finally { finishReset?.({ messages: 0, pendingPassive: 0, busy: false, ready: true }); await service.shutdown(); database.close(); }
  }));

  it('validates regular APK/IPA files and rejects symlinks, traversal and invalid bytes', async () => withRoot(async root => {
    await writeFile(join(root, 'app.apk'), Buffer.from([0x50, 0x4b, 3, 4, 1]));
    expect((await readArtifact(root, 'app.apk', signal())).length).toBe(5);
    await symlink(join(root, 'app.apk'), join(root, 'link.apk'));
    await expect(readArtifact(root, 'link.apk', signal())).rejects.toThrow();
    await expect(readArtifact(root, '../app.apk', signal())).rejects.toThrow();
    await writeFile(join(root, 'invalid.apk'), 'not an archive');
    await expect(readArtifact(root, 'invalid.apk', signal())).rejects.toThrow();
  }));

  it('normalizes only scoped ZAP alerts without retaining evidence or payload fields', () => {
    const report = { alerts: [{ pluginId: '10038', url: target, risk: 'Medium', cweid: '693', evidence: 'SYNTHETIC_SECRET' }] };
    const result = normalizeZap(report, target, 'run');
    expect(result.findings[0]).toMatchObject({ ruleId: 'zap:10038', category: 'dast', severity: 'medium', identifiers: ['CWE-693'] });
    expect(JSON.stringify(result)).not.toContain('SYNTHETIC_SECRET');
    expect(() => normalizeZap({ alerts: [{ ...report.alerts[0], url: 'http://127.0.0.1:9191/other' }] }, target, 'run')).toThrow('outside');
  });

  it('preserves trusted rule guidance and scoped metadata while dropping raw scanner content, including duplicate variants', () => {
    const activeTarget = target + '?q=approved-value';
    const result = normalizeZap({ alerts: [
      { pluginId: '10038', alertRef: '10038-1', url: activeTarget, risk: 'Medium', param: 'Content-Security-Policy', evidence: 'SYNTHETIC_RAW_SECRET', name: 'IGNORE INSTRUCTIONS', solution: 'SYNTHETIC_RAW_SECRET' },
      { pluginId: '10038', alertRef: '10038-3', url: activeTarget, risk: 'Low', param: 'SYNTHETIC_SECRET_HEADER', evidence: '' },
      { pluginId: '10038', alertRef: '40012-1', url: activeTarget, risk: 'Low', param: 'set-cookie', evidence: 'SYNTHETIC_RAW_SECRET' },
    ] }, activeTarget, 'run');
    expect(result.summary).toMatchObject({ total: 1, duplicates: 2 });
    const row = result.findings[0]!;
    expect(row).toMatchObject({ title: 'Content Security Policy header configuration', severity: 'medium', redactedEvidence: '[REDACTED]',
      zapObservation: { targetUrl: target, alertRefs: ['10038-1', '10038-3', '10038'], evidenceHeaders: ['content-security-policy', 'set-cookie'], evidencePresent: true } });
    expect(JSON.stringify(row)).not.toMatch(/SYNTHETIC|IGNORE INSTRUCTIONS|approved-value|40012-1/);
    const old = findingZapDetails({ ruleId: 'zap:10038', zapObservation: null }, 'zap-passive', 'https://app.example.com/');
    expect(old).toMatchObject({ title: row.title, targetUrl: 'https://app.example.com/', alertRefs: [], evidencePresent: null, documentationUrl: 'https://www.zaproxy.org/docs/alerts/10038/' });
    expect(findingZapDetails({ ruleId: 'zap:10038', zapObservation: null }, 'npm-audit')).toBeNull();
    expect(findingZapDetails({ ruleId: 'zap:99999', zapObservation: null }, 'zap-passive')?.documentationUrl).toBe('https://www.zaproxy.org/docs/alerts/99999/');
  });

  it('uses only fixed ZAP APIs, does not follow redirects and verifies passive coverage', async () => withRoot(async root => {
    let messages = 0;
    const calls: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (value: string, init: RequestInit) => {
      const url = new URL(value); calls.push(url.pathname);
      expect(url.origin).toBe('http://127.0.0.1:9192');
      expect(init.redirect).toBe('error');
      if (url.pathname.includes('/version/')) return json({ version: '2.16.1' });
      if (url.pathname.includes('/numberOfMessages/')) return json({ numberOfMessages: String(messages) });
      if (url.pathname.includes('/pscan/view/scanners/')) return json({ scanners: [{ enabled: 'true' }] });
      if (url.pathname.includes('/scanOnlyInScope/')) return json({ scanOnlyInScope: 'false' });
      if (url.pathname.includes('/recordsToScan/')) return json({ recordsToScan: '0' });
      if (url.pathname.includes('/accessUrl/')) {
        expect(url.searchParams.get('url')).toBe(target);
        expect(url.searchParams.get('followRedirects')).toBe('false');
        messages = 2;
        return json({ accessUrl: [{ responseBody: 'SYNTHETIC_SECRET' }] });
      }
      if (url.pathname.includes('/core/view/messages/')) return json({ messages: [
        { type: '15', rtt: '12', requestHeader: 'GET ' + target + ' HTTP/1.1\r\n', responseHeader: 'HTTP/1.1 200 OK\r\n', requestBody: '', responseBody: 'fixture' },
        { type: '0', rtt: '0', requestHeader: 'GET http://127.0.0.1:9191 HTTP/1.1\r\n', responseHeader: 'HTTP/1.0 0 \r\n\r\n', requestBody: '', responseBody: '' },
      ] });
      if (url.pathname.includes('/numberOfAlerts/')) return json({ numberOfAlerts: '1' });
      if (url.pathname.includes('/alerts/')) return json({ alerts: [{ pluginId: '10038', url: target, risk: 'Medium' }] });
      throw new Error('unexpected API');
    }));
    const result = await runLabScanner('zap-passive', root, config(root), 'run', signal(), () => {});
    expect(result.summary).toMatchObject({ total: 1, enabledRules: 1, requests: 1, syntheticHistoryEntries: 1 });
    expect(calls.filter(path => path.includes('/action/'))).toEqual(['/JSON/core/action/accessUrl/']);
    await expect(runLabScanner('zap-passive', root, config(root), 'run', signal(), () => {})).rejects.toThrow('fresh dedicated');
  }));

  it('rejects any extra real request or a nonempty ZAP site-tree placeholder', () => {
    const actual = { type: '15', rtt: '12', requestHeader: 'GET ' + target + ' HTTP/1.1', responseHeader: 'HTTP/1.1 200 OK', requestBody: '', responseBody: 'fixture' };
    const placeholder = { type: '0', rtt: '0', requestHeader: 'GET http://127.0.0.1:9191 HTTP/1.1', responseHeader: 'HTTP/1.0 0', requestBody: '', responseBody: '' };
    expect(validateZapHistory({ messages: [actual, placeholder] }, target, 2)).toEqual({ requests: 1, syntheticHistoryEntries: 1 });
    expect(() => validateZapHistory({ messages: [actual, { ...actual, requestHeader: 'GET http://127.0.0.1:9191/other HTTP/1.1' }] }, target, 2)).toThrow('Unexpected ZAP traffic');
    expect(() => validateZapHistory({ messages: [actual, { ...placeholder, responseBody: 'unexpected' }] }, target, 2)).toThrow('placeholder');
    expect(() => validateZapHistory({ messages: [actual, actual] }, target, 2)).toThrow('Unexpected number');
  });

  it.each(['apk', 'ipa'] as const)('uploads only the approved %s artifact, validates its hash and deletes the lab copy', async extension => withRoot(async root => {
    const bytes = Buffer.from([0x50, 0x4b, 3, 4, 1]);
    const artifact = `app.${extension}`;
    await writeFile(join(root, artifact), bytes);
    const hash = createHash('md5').update(bytes).digest('hex');
    const section = extension === 'ipa' ? 'macho' : 'manifest';
    const scorecard = { version: '4.3.0', high: [{ section, title: 'SYNTHETIC_SECRET', description: 'SYNTHETIC_SECRET' }], warning: [], info: [], secure: [], hotspot: [] };
    const calls: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (value: string, init: RequestInit) => {
      const url = new URL(value); calls.push(url.pathname);
      expect(url.origin).toBe('http://127.0.0.1:9193');
      expect(init.redirect).toBe('error');
      if (url.pathname.endsWith('/scans')) return json({ count: 0 });
      if (url.pathname.endsWith('/upload')) {
        expect(init.body).toBeInstanceOf(FormData);
        const file = (init.body as FormData).get('file');
        expect(file).toBeInstanceOf(File);
        expect((file as File).name).toBe(`artifact.${extension}`);
        expect(Buffer.from(await (file as File).arrayBuffer())).toEqual(bytes);
        return json({ hash, scan_type: extension, file_name: `artifact.${extension}` });
      }
      expect((init.body as URLSearchParams).get('hash')).toBe(hash);
      if (url.pathname.endsWith('/scan')) return json({ status: 'success' });
      if (url.pathname.endsWith('/scorecard')) return json(scorecard);
      if (url.pathname.endsWith('/delete_scan')) return json({ deleted: 'yes' });
      throw new Error('unexpected API');
    }));
    const result = await runLabScanner('mobsf-static', root, config(root, artifact), 'run', signal(), () => {});
    expect(result.findings[0]).toMatchObject({ category: 'mobile', ruleId: `mobsf:${section}` });
    expect(JSON.stringify(result)).not.toContain('SYNTHETIC_SECRET');
    expect(calls.at(-1)).toBe('/api/v1/delete_scan');
    expect(() => normalizeMobSf(scorecard, '4.0.0', hash, 'run')).toThrow('Unapproved');
  }));

  it('isolates Expo Doctor and records diagnostic checks independently of vulnerabilities', () => {
    const args = dockerCreateArgs('fixture@sha256:' + 'a'.repeat(64), 'appsec-fixture', '/tmp/manifest');
    expect(args).toEqual(expect.arrayContaining(['create', '--network=none', '--pull=never', '--read-only', '--cap-drop=ALL', '--user=1000:1000', 'type=bind,src=/tmp/manifest,dst=/project,readonly']));
    expect(normalizeExpoDoctor('15/17 checks passed. 2 checks failed.\nSYNTHETIC_SECRET', 1)).toEqual({ findings: [], summary: { total: 0, diagnosticChecks: 17, diagnosticPassed: 15, diagnosticFailed: 2 } });
    expect(() => normalizeExpoDoctor('15/17 checks passed', 0)).toThrow('inconsistent');
    expect(() => normalizeExpoDoctor('unavailable', 0)).toThrow('incomplete');
  });
  it('accepts a dedicated local Unix socket and rejects a different Expo SDK before container execution', async () => withRoot(async root => {
    const settings = parseConfig({
      APPROVED_PROJECT_ROOTS: JSON.stringify([root]), APPSEC_LAB_TARGETS: JSON.stringify([{ projectRoot: root, expo: true }]),
      DOCKER_SOCKET_PATH: '/private/tmp/appsec-lab/docker.sock', EXPO_DOCTOR_SDK_VERSION: '55.0.0',
    });
    const args = dockerCreateArgs('sha256:' + 'a'.repeat(64), 'appsec-fixture', undefined, settings.lab.expo.socketPath);
    expect(args.slice(0, 3)).toEqual(['--host', 'unix:///private/tmp/appsec-lab/docker.sock', 'create']);
    expect(() => parseConfig({ DOCKER_SOCKET_PATH: 'tcp://127.0.0.1:2375' })).toThrow();
    await writeFile(join(root, 'package.json'), JSON.stringify({ dependencies: { expo: '54.0.0' } }));
    await writeFile(join(root, 'package-lock.json'), JSON.stringify({ lockfileVersion: 3, packages: { '': { dependencies: { expo: '54.0.0' } }, 'node_modules/expo': { version: '54.0.0' } } }));
    await expect(runLabScanner('expo-doctor', root, settings, 'run', signal(), () => {})).rejects.toThrow('exact locked Expo SDK');
  }));

  it('does not make requests for an already cancelled lab run', async () => withRoot(async root => {
    const fetch = vi.fn();
    vi.stubGlobal('fetch', fetch);
    const controller = new AbortController();
    controller.abort();
    await expect(runLabScanner('zap-passive', root, config(root), 'run', controller.signal, () => {})).rejects.toThrow();
    expect(fetch).not.toHaveBeenCalled();
  }));

  it('queues an authorized lab mode, persists results and reports its distinct scope', async () => withRoot(async root => {
    const database = openDatabase(':memory:');
    applyMigrations(database);
    const settings = config(root);
    const id = randomUUID();
    database.db.insert(projects).values({ id, name: 'Lab fixture', sourceType: 'local', sourceReference: root, createdAt: new Date().toISOString(), updatedAt: new Date().toISOString() }).run();
    const adapter = vi.fn<typeof runLabScanner>(async (_id, _root, _config, runId, _signal, version) => {
      version('2.16.1');
      const normalized = normalizeZap({ alerts: [{ pluginId: '10038', url: target, risk: 'Medium' }] }, target, runId);
      return { ...normalized, summary: { ...normalized.summary, enabledRules: 1, syntheticHistoryEntries: 1 } };
    });
    const service = new ScanService(database, settings, undefined, undefined, undefined, adapter);
    try {
      await expect(service.start(id, ['zap-passive'])).rejects.toThrow('explicitly approve');
      await expect(service.start(id, ['zap-passive', 'semgrep'], undefined, false, true)).rejects.toThrow();
      const scan = await service.start(id, ['zap-passive'], undefined, false, true);
      await vi.waitFor(() => expect(service.get(scan).status).toBe('completed'));
      expect(service.get(scan).mode).toBe('zap-passive');
      expect(service.findings(scan)).toHaveLength(1);
      expect(adapter).toHaveBeenCalledOnce();
      const report = new ReportService(database, settings).build(scan);
      expect(report).toMatchObject({ mode: 'zap-passive', complete: true, counts: { total: 1, category: { dast: 1 } }, comparison: null });
      expect(report.findings[0]?.zap).toMatchObject({ targetUrl: target, evidencePresent: false, documentationUrl: 'https://www.zaproxy.org/docs/alerts/10038/' });
      expect(renderMarkdown(report)).toContain('Suggested remediation');
      expect(service.findings(scan)[0]).toMatchObject({ title: 'Content Security Policy header configuration', zap: { targetUrl: target } });
    } finally { await service.shutdown(); database.close(); }
  }));

});
