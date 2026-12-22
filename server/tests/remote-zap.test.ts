import { afterEach, describe, expect, it, vi } from 'vitest';
import { remoteZapUrlSchema, startScanSchema } from '@appsec/shared';
import { randomUUID } from 'node:crypto';
import { isPublicIpv4, responseHar, selectPublicAddress } from '../src/modules/lab/remote-zap.js';
import { runRemoteZap, runRemoteZapCrawl } from '../src/modules/lab/runner.js';
import { openDatabase } from '../src/db/client.js';
import { applyMigrations } from '../src/db/migration.js';
import { projects } from '../src/db/schema/index.js';
import { ScanService } from '../src/modules/scans/service.js';
import { ReportService } from '../src/modules/reports/service.js';
import { parseConfig } from '../src/config/index.js';

const target = 'https://app.example.com/';
const sample = { status: 200, statusText: 'OK', httpVersion: 'HTTP/1.1', headers: [{ name: 'Content-Type', value: 'text/html' }], body: Buffer.from('<html>fixture</html>'), duration: 10 };
const config = parseConfig({ ZAP_API_URL: 'http://127.0.0.1:8090', ZAP_API_KEY: 'synthetic-key', ZAP_VERSION: '2.17.1' });
afterEach(() => vi.unstubAllGlobals());

describe('authorized public HTTPS passive ZAP', () => {
  it('requires explicit authorization and only accepts a public HTTPS hostname with a bounded path', () => {
    expect(remoteZapUrlSchema.parse('https://APP.example.com')).toBe(target);
    for (const url of ['http://example.com/', 'https://localhost/', 'https://127.0.0.1/', 'https://2130706433/', 'https://[::1]/', 'https://foo.local/', 'https://user@example.com/', 'https://example.com:443/', 'https://example.com/?x=secret', 'https://example.com/#fragment', 'https://example.com/../admin', 'https://example.com/%2f']) {
      expect(remoteZapUrlSchema.safeParse(url).success, url).toBe(false);
    }
    const input = { projectId: randomUUID(), scanners: ['zap-passive'], labConsent: true, networkConsent: true, remoteZap: { url: target, authorized: true } };
    expect(startScanSchema.safeParse(input).success).toBe(true);
    for (const change of [{ networkConsent: false }, { labConsent: false }, { activeConsent: true }, { scanners: ['zap-active'] }, { scanners: ['zap-passive', 'semgrep'] }, { remoteZap: { url: target, authorized: false } }]) {
      expect(startScanSchema.safeParse({ ...input, ...change }).success).toBe(false);
    }
  });

  it('accepts controlled remote crawl only with distinct same-origin HTTPS pages and explicit consent', () => {
    const input = { projectId: randomUUID(), scanners: ['zap-crawl'], labConsent: true, networkConsent: true, remoteZap: { url: target, authorized: true, crawlUrls: [target, target + 'about'] } };
    expect(startScanSchema.parse(input).remoteZap?.crawlUrls).toEqual([target, target + 'about']);
    expect(startScanSchema.safeParse({ ...input, remoteZap: { ...input.remoteZap, url: '', crawlUrls: ['', '/about'] } }).success).toBe(false);
    for (const crawlUrls of [undefined, [target], [target, target], [target + 'about', target + 'other'], [target, 'https://other.example.com/'], [target, target + 'about?secret=value'], [target, 'not a URL'], [target, ...Array.from({ length: 10 }, (_, index) => target + index)]]) {
      expect(startScanSchema.safeParse({ ...input, remoteZap: { ...input.remoteZap, crawlUrls } }).success).toBe(false);
    }
    for (const change of [{ scanners: ['zap-passive'] }, { activeConsent: true }, { networkConsent: false }, { labConsent: false }]) expect(startScanSchema.safeParse({ ...input, ...change }).success).toBe(false);
  });

  it('rejects private, reserved, mapped and mixed DNS answers', () => {
    for (const address of ['127.0.0.1', '10.0.0.1', '192.168.1.1', '172.16.0.1', '100.64.0.1', '169.254.169.254', '0.0.0.0', '192.0.2.1', '198.18.0.1', '198.51.100.1', '203.0.113.1', '224.0.0.1', '255.255.255.255', '::ffff:127.0.0.1']) expect(isPublicIpv4(address), address).toBe(false);
    expect(selectPublicAddress(['8.8.8.8', '1.1.1.1'])).toBe('8.8.8.8');
    expect(() => selectPublicAddress(['8.8.8.8', '127.0.0.1'])).toThrow('public IPv4');
    expect(() => selectPublicAddress([])).toThrow('public IPv4');
  });

  it('persists the remote URL and uses an approved GitHub asset without cloning it', async () => {
    const db = openDatabase(':memory:');
    applyMigrations(db);
    const id = randomUUID();
    const settings = parseConfig({ APPROVED_GITHUB_REPOS: '["owner/repo"]' });
    db.db.insert(projects).values({ id, name: 'fixture', sourceType: 'github', sourceReference: 'owner/repo', defaultBranch: 'main', createdAt: '2026-01-01', updatedAt: '2026-01-01' }).run();
    const source = vi.fn(async () => { throw new Error('Remote scan must not clone a repository'); });
    const runner = vi.fn(async (_config: typeof config, url: string, _runId: string, _signal: AbortSignal, onVersion: (version: string) => void) => {
      expect(url).toBe(target);
      onVersion('2.17.1');
      return { summary: { remotePassive: 1, total: 0, requests: 1, syntheticHistoryEntries: 0, enabledRules: 62, duplicates: 0 }, findings: [] };
    });
    const crawlRunner = vi.fn(async (_config: typeof config, url: string, scope: string[], _runId: string, _signal: AbortSignal, onVersion: (version: string) => void) => {
      expect(url).toBe(target);
      expect(scope).toEqual([target, target + 'about']);
      onVersion('2.17.1');
      return { summary: { remotePassive: 1, remoteCrawl: 1, total: 0, requests: 2, syntheticHistoryEntries: 0, enabledRules: 62, duplicates: 0, visitedPages: 2, approvedPages: 2, maxDepth: 3 }, findings: [] };
    });
    const service = new ScanService(db, settings, undefined, undefined, source, undefined, runner, undefined, crawlRunner);
    try {
      await expect(service.start(id, ['zap-active'], undefined, false, true, true, undefined, { url: target, authorized: true })).rejects.toThrow('separately approved passive');
      const scan = await service.start(id, ['zap-passive'], undefined, false, true, false, undefined, { url: target, authorized: true });
      await vi.waitFor(() => expect(service.get(scan).status).toBe('completed'));
      expect(service.get(scan)).toMatchObject({ labTargetUrl: target, sourceBranch: null, sourceRevision: null });
      expect(new ReportService(db, settings).build(scan).labTargetUrl).toBe(target);
      expect(source).not.toHaveBeenCalled();
      expect(runner).toHaveBeenCalledTimes(1);
      const crawl = await service.start(id, ['zap-crawl'], undefined, false, true, false, undefined, { url: target, authorized: true, crawlUrls: [target, target + 'about'] });
      await vi.waitFor(() => expect(service.get(crawl).status).toBe('completed'));
      expect(service.get(crawl)).toMatchObject({ labTargetUrl: target, labTargetUrls: [target, target + 'about'], mode: 'zap-crawl' });
      expect(new ReportService(db, settings).build(crawl).labTargetUrls).toEqual([target, target + 'about']);
      expect(crawlRunner).toHaveBeenCalledTimes(1);
      expect(source).not.toHaveBeenCalled();
    } finally { await service.shutdown(); db.close(); }
  });

  it('imports one captured response via POST with network replays disabled and imports only scoped findings', async () => {
    let count = 0;
    const actions: string[] = [];
    vi.stubGlobal('fetch', vi.fn(async (value: string, init: RequestInit) => {
      const url = new URL(value);
      expect(url.origin).toBe('http://127.0.0.1:8090');
      expect(init.redirect).toBe('error');
      const json = (body: unknown) => new Response(JSON.stringify(body));
      if (url.pathname.endsWith('/version/')) return json({ version: '2.17.1' });
      if (url.pathname.endsWith('/numberOfMessages/')) return json({ numberOfMessages: String(count) });
      if (url.pathname.endsWith('/recordsToScan/')) return json({ recordsToScan: '0' });
      if (url.pathname.endsWith('/scanners/')) return json({ scanners: [{ enabled: true }] });
      if (url.pathname.endsWith('/scanOnlyInScope/')) return json({ scanOnlyInScope: false });
      if (url.pathname.endsWith('/installedAddons/')) return json({ installedAddons: [{ id: 'exim', version: '0.22.0' }] });
      if (url.pathname.endsWith('/importHar/')) {
        actions.push(url.pathname);
        expect(init.method).toBe('POST');
        expect(new Headers(init.headers).get('Content-Type')).toBe('application/x-www-form-urlencoded');
        const params = init.body as URLSearchParams;
        expect(params.get('sendRequests')).toBe('false');
        expect(params.get('maxMessages')).toBe('1');
        const har = JSON.parse(params.get('data')!);
        const expected = JSON.parse(responseHar(target, sample));
        expect(har.log.entries).toHaveLength(1);
        expect(har.log.entries[0].request).toEqual(expected.log.entries[0].request);
        expect(har.log.entries[0].response).toEqual(expected.log.entries[0].response);
        count = 1;
        return json({ Result: 'OK' });
      }
      if (url.pathname.endsWith('/messages/')) return json({ messages: [{ type: 1, rtt: 0, requestHeader: `GET ${target} HTTP/1.1`, responseHeader: 'HTTP/1.1 200 OK', requestBody: '', responseBody: 'fixture' }] });
      if (url.pathname.endsWith('/numberOfAlerts/')) return json({ numberOfAlerts: '1' });
      if (url.pathname.endsWith('/alerts/')) return json({ alerts: [{ pluginId: '10038', url: target, risk: 'Medium', evidence: 'SYNTHETIC_SECRET' }] });
      throw new Error('Unexpected ZAP API');
    }));
    const capture = vi.fn(async () => sample);
    const result = await runRemoteZap(config, target, 'run', new AbortController().signal, () => {}, capture);
    expect(capture).toHaveBeenCalledTimes(1);
    expect(actions).toEqual(['/JSON/exim/action/importHar/']);
    expect(result.summary).toMatchObject({ remotePassive: 1, requests: 1, enabledRules: 1, total: 1 });
    expect(JSON.stringify(result)).not.toContain('SYNTHETIC_SECRET');
  });
  it('captures only reached authorized pages once, never follows redirects or replays requests through ZAP', async () => {
    const urls = [target, target + 'about', target + 'redirect', target + 'unlinked', target + 'level2', target + 'level3', target + 'level4'];
    const content = new Map([
      [target, '<a href="/about">About</a><a href="/redirect">Redirect</a><a href="/not-approved">No</a><a href="https://other.example.com/">Outside</a><form action="/unlinked"></form>'],
      [target + 'about', '<a href="/">Home</a><a href="/level2">Second level</a>'],
      [target + 'redirect', '<a href="/unlinked">Ignored redirect body</a>'],
      [target + 'level2', '<a href="/level3">Third level</a>'],
      [target + 'level3', '<a href="/level4">Beyond depth</a>'],
    ]);
    const history: { type: number; rtt: number; requestHeader: string; responseHeader: string; requestBody: string; responseBody: string }[] = [];
    const importedUrls: string[] = [];
    const capture = vi.fn(async (url: string) => ({
      ...sample, status: url.endsWith('/redirect') ? 302 : 200,
      body: Buffer.from(content.get(url) ?? 'not reached'),
    }));
    vi.stubGlobal('fetch', vi.fn(async (value: string, init: RequestInit) => {
      const url = new URL(value);
      expect(url.origin).toBe('http://127.0.0.1:8090');
      expect(init.redirect).toBe('error');
      const json = (body: unknown) => new Response(JSON.stringify(body));
      if (url.pathname.endsWith('/version/')) return json({ version: '2.17.1' });
      if (url.pathname.endsWith('/installedAddons/')) return json({ installedAddons: [{ id: 'exim', version: '0.22.0' }] });
      if (url.pathname.endsWith('/numberOfMessages/')) return json({ numberOfMessages: String(history.length) });
      if (url.pathname.endsWith('/ascan/view/scans/')) return json({ scans: [] });
      if (url.pathname.endsWith('/recordsToScan/')) return json({ recordsToScan: '0' });
      if (url.pathname.endsWith('/scanners/')) return json({ scanners: [{ enabled: true }] });
      if (url.pathname.endsWith('/scanOnlyInScope/')) return json({ scanOnlyInScope: false });
      if (url.pathname.endsWith('/importHar/')) {
        expect(init.method).toBe('POST');
        const params = init.body as URLSearchParams;
        expect(params.get('sendRequests')).toBe('false');
        expect(params.get('maxMessages')).toBe('1');
        const har = JSON.parse(params.get('data')!);
        const entry = har.log.entries[0];
        importedUrls.push(entry.request.url);
        history.push({ type: 15, rtt: 0, requestHeader: `GET ${entry.request.url} HTTP/1.1`, responseHeader: `HTTP/1.1 ${entry.response.status} OK\r\nContent-Type: text/html`, requestBody: '', responseBody: Buffer.from(entry.response.content.text, 'base64').toString('utf8') });
        return json({ Result: 'OK' });
      }
      if (url.pathname.endsWith('/messages/')) return json({ messages: history.slice(Number(url.searchParams.get('start')), Number(url.searchParams.get('start')) + Number(url.searchParams.get('count'))) });
      if (url.pathname.endsWith('/numberOfAlerts/')) return json({ numberOfAlerts: '2' });
      if (url.pathname.endsWith('/alerts/')) return json({ alerts: [{ pluginId: '10038', url: target, risk: 'Medium' }, { pluginId: '10038', url: target + 'about', risk: 'Medium' }] });
      throw new Error('Unexpected ZAP API');
    }));
    const result = await runRemoteZapCrawl(config, target, urls, 'run', new AbortController().signal, () => {}, capture);
    expect(importedUrls).toEqual([target, target + 'about', target + 'redirect', target + 'level2', target + 'level3']);
    expect(capture.mock.calls.map(([url]) => url)).toEqual(importedUrls);
    expect(result.summary).toMatchObject({ remoteCrawl: 1, requests: 5, visitedPages: 5, approvedPages: 7, total: 2, maxDepth: 3 });
    expect(result.findings.map(row => row.zapObservation?.targetUrl)).toEqual([target, target + 'about']);
  });

});
