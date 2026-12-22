import { describe, expect, it, vi } from 'vitest';
import { randomUUID } from 'node:crypto';
import { startScanSchema } from '@appsec/shared';
import { parseConfig } from '../src/config/index.js';
import { activeUrlMatches, crawlLinks, inspectHistory, runZapCrawl, runZapActive } from '../src/modules/lab/zap-extended.js';

const seed = 'http://127.0.0.1:9191/test';
const child = seed + '/child';
const activeTarget = seed + '/search?q=fixture';
const message = (url: string, body = '', method = 'GET') => ({
  type: 15, rtt: 1, requestHeader: `${method} ${url} HTTP/1.1\r\n`, requestBody: '' as const,
  responseHeader: 'HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n', responseBody: body,
});

describe('scoped ZAP crawling and active testing', () => {
  it('requires active consent and an isolated, same-origin configured endpoint', () => {
    const projectId = randomUUID();
    expect(startScanSchema.safeParse({ projectId, scanners: ['zap-crawl'], labConsent: true }).success).toBe(true);
    expect(startScanSchema.safeParse({ projectId, scanners: ['zap-active'], labConsent: true }).success).toBe(false);
    expect(startScanSchema.safeParse({ projectId, scanners: ['zap-active'], labConsent: true, activeConsent: true }).success).toBe(true);
    expect(startScanSchema.safeParse({ projectId, scanners: ['zap-active', 'zap-crawl'], labConsent: true, activeConsent: true }).success).toBe(false);
    const configure = (options: Record<string, unknown>) => parseConfig({
      APPROVED_PROJECT_ROOTS: '["/tmp/test"]',
      APPSEC_LAB_TARGETS: JSON.stringify([{ projectRoot: '/tmp/test', zapUrl: seed, ...options }]),
    });
    expect(configure({ zapCrawlUrls: [seed, child], zapActiveUrl: activeTarget, zapActiveIsolated: true }).lab.targets[0]?.zapActiveUrl).toBe(activeTarget);
    expect(() => configure({ zapActiveUrl: activeTarget })).toThrow();
    expect(() => configure({ zapCrawlUrls: [seed, 'http://127.0.0.1:9192/test'] })).toThrow();
    expect(() => configure({ zapActiveUrl: activeTarget + '&second=value', zapActiveIsolated: true })).toThrow();
  });

  it('discovers only exact approved literal links and permits mutations only within one approved query parameter', () => {
    const html = '<a href="/test/child">yes</a><a href="/test/other">no</a><a href="http://127.0.0.1:8000/">no</a><a href="/test/child?extra=1">no</a>';
    expect(crawlLinks(html, seed, new Set([seed, child]))).toEqual([child]);
    expect(activeUrlMatches(seed + '/search?q=changed', activeTarget)).toBe(true);
    expect(activeUrlMatches(seed + '/search?q=one&q=two', activeTarget)).toBe(false);
    expect(activeUrlMatches(seed + '/search?other=value', activeTarget)).toBe(false);
    expect(activeUrlMatches(seed + '/other?q=changed', activeTarget)).toBe(false);
    expect(() => inspectHistory([message(seed, '', 'POST')], [seed], url => url === seed, 10)).toThrow('non-GET');
    expect(() => inspectHistory([message(child)], [seed], url => url === seed, 10)).toThrow('outside');
  });

  it('performs bounded linked GET requests, rejects out-of-scope alerts, and never invokes an active scan', async () => {
    const history: ReturnType<typeof message>[] = [];
    const call = vi.fn(async (endpoint: string, params: Record<string, string> = {}) => {
      if (endpoint === 'core/view/numberOfMessages') return { numberOfMessages: String(history.length) };
      if (endpoint === 'ascan/view/scans') return { scans: [] };
      if (endpoint === 'pscan/view/recordsToScan') return { recordsToScan: '0' };
      if (endpoint === 'pscan/view/scanners') return { scanners: [{ enabled: 'true' }] };
      if (endpoint === 'pscan/view/scanOnlyInScope') return { scanOnlyInScope: 'false' };
      if (endpoint === 'core/action/accessUrl') {
        expect(params.followRedirects).toBe('false');
        expect([seed, child]).toContain(params.url);
        history.push(message(params.url!, params.url === seed ? '<a href="/test/child">child</a><a href="/unapproved">no</a>' : 'child'));
        return { accessUrl: [{}] };
      }
      if (endpoint === 'core/view/messages') return { messages: history };
      if (endpoint === 'alert/view/numberOfAlerts') return { numberOfAlerts: '1' };
      if (endpoint === 'alert/view/alerts') return { alerts: [{ pluginId: '10038', url: child, risk: 'Medium', evidence: 'SYNTHETIC_SECRET' }] };
      throw new Error('Unexpected API endpoint');
    });
    const result = await runZapCrawl(call, seed, [seed, child], 'run', new AbortController().signal);
    expect(result.summary).toMatchObject({ requests: 2, visitedPages: 2, approvedPages: 2, total: 1 });
    expect(result.findings[0]).toMatchObject({ relativePath: 'test/child', category: 'dast' });
    expect(JSON.stringify(result)).not.toContain('SYNTHETIC_SECRET');
    expect(call.mock.calls.filter(([endpoint]) => endpoint.includes('/action/')).map(([endpoint]) => endpoint)).toEqual(['core/action/accessUrl','core/action/accessUrl']);
  });

  it('stops an attempted active scan on failure and restores scanner options', async () => {
    const history: ReturnType<typeof message>[] = [];
    const options: Record<string, string> = { TargetParamsInjectable: '35', TargetParamsEnabledRPC: '191', AddQueryParam: 'false', ThreadPerHost: '4', DelayInMs: '0', MaxScanDurationInMins: '0', MaxRuleDurationInMins: '0' };
    let mode = 'standard';
    let attempted = false;
    let stopped = false;
    const call = vi.fn(async (endpoint: string, params: Record<string, string> = {}) => {
      if (endpoint === 'core/view/numberOfMessages') return { numberOfMessages: String(history.length) };
      if (endpoint === 'ascan/view/scans') return { scans: attempted ? [{ id: '1', state: stopped ? 'STOPPED' : 'RUNNING' }] : [] };
      if (endpoint === 'pscan/view/recordsToScan') return { recordsToScan: '0' };
      if (endpoint === 'pscan/view/scanners') return { scanners: [{ enabled: 'true' }] };
      if (endpoint === 'pscan/view/scanOnlyInScope') return { scanOnlyInScope: 'false' };
      if (endpoint === 'core/view/mode') return { mode };
      if (endpoint === 'context/view/contextList') return { contextList: [] };
      if (endpoint === 'context/action/newContext') return { contextId: '2' };
      if (endpoint === 'core/action/setMode') mode = params.mode!;
      if (endpoint === 'ascan/view/scanners') return { scanners: [{ id: '40012', enabled: 'true', attackStrength: 'LOW', alertThreshold: 'MEDIUM' }] };
      if (endpoint.startsWith('ascan/view/option')) { const key = endpoint.replace('ascan/view/option',''); return { [key]: options[key] }; }
      if (endpoint.startsWith('ascan/action/setOption')) options[endpoint.replace('ascan/action/setOption','')] = Object.values(params)[0]!;
      if (endpoint === 'core/action/accessUrl') { history.push(message(activeTarget)); return { accessUrl: [{}] }; }
      if (endpoint === 'core/view/messages') return { messages: history };
      if (endpoint === 'ascan/action/scan') { attempted = true; expect(params).toMatchObject({ url: activeTarget, recurse: 'false', inScopeOnly: 'true', method: 'GET', postData: '' }); return { scan: '1' }; }
      if (endpoint === 'ascan/view/status') throw new Error('simulated failure');
      if (endpoint === 'ascan/action/stop') stopped = true;
      return { Result: 'OK' };
    });
    await expect(runZapActive(call, activeTarget, 'run', new AbortController().signal)).rejects.toThrow('simulated failure');
    expect(stopped).toBe(true);
    expect(options.TargetParamsInjectable).toBe('35');
    expect(call.mock.calls.some(([endpoint]) => endpoint === 'ascan/action/removeScanPolicy')).toBe(true);
  });
});
