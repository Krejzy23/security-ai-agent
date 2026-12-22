import { createHash, randomUUID } from 'node:crypto';
import { setTimeout as delay } from 'node:timers/promises';
import { z } from 'zod';
import { InputError } from '../projects/source.js';
import { normalizeZap } from './results.js';

type Call = (endpoint: string, params?: Record<string, string>, signal?: AbortSignal) => Promise<unknown>;
const number = z.union([z.number(), z.string().regex(/^\d{1,8}$/).transform(Number)]).pipe(z.number().int().nonnegative());
const ACTIVE_RULE = '40012';
const MAX_ACTIVE_REQUESTS = 100;
const MAX_DEPTH = 3;
const MAX_HISTORY = MAX_ACTIVE_REQUESTS + 10;
const messageSchema = z.object({
  type: z.coerce.number().int(), rtt: z.coerce.number().int().nonnegative(),
  requestHeader: z.string().max(65536), responseHeader: z.string().max(65536),
  requestBody: z.literal(''), responseBody: z.string().max(1024 * 1024),
});
type Message = z.infer<typeof messageSchema>;
const actionResult = z.object({ Result: z.literal('OK') });

function escapeRegex(text: string) { return text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

// Exact URL path and exact single approved parameter name; values are never stored.
export function activeUrlMatches(url: string, seed: string) {
  try {
    const actual = new URL(url), approved = new URL(seed);
    const keys = [...actual.searchParams.keys()];
    return !actual.username && !actual.password && !actual.hash && actual.origin === approved.origin &&
      actual.pathname === approved.pathname && keys.length === 1 && keys[0] === [...approved.searchParams.keys()][0];
  } catch { return false; }
}

export function crawlLinks(html: string, current: string, allowed: ReadonlySet<string>) {
  const links = new Set<string>();
  // Only literal quoted anchor hrefs from bounded HTML. The exact configured
  // allowlist is the authority for every outgoing request.
  for (const match of html.matchAll(/<a\b[^<>]*?\s+href\s*=\s*(?:"([^"]*)"|'([^']*)')/gi)) {
    try {
      const href = match[1] ?? match[2] ?? '';
      if (!href || /[\s\\]/.test(href)) continue;
      const url = new URL(href, current);
      if (!url.username && !url.password && !url.hash && allowed.has(url.href)) links.add(url.href);
    } catch { /* malformed link */ }
  }
  return [...links];
}

function placeholderAllowed(url: string, allowed: string[]) {
  try {
    const candidate = new URL(url);
    return !candidate.search && !candidate.hash && !candidate.username && !candidate.password &&
      allowed.some(value => {
        const approved = new URL(value);
        return candidate.origin === approved.origin && (candidate.pathname === '/' ||
          candidate.pathname === approved.pathname || approved.pathname.startsWith(candidate.pathname.replace(/\/$/, '') + '/'));
      });
  } catch { return false; }
}

export function inspectHistory(messages: Message[], allowed: string[], matches: (url: string) => boolean, maxRequests: number) {
  const real: { url: string; body: string; status: number; contentType: string }[] = [];
  let placeholders = 0;
  for (const message of messages) {
    const first = message.requestHeader.split(/\r?\n/, 1)[0] ?? '';
    const request = /^GET (\S+) HTTP\/1\.[01]$/.exec(first);
    const status = message.responseHeader.split(/\r?\n/, 1)[0] ?? '';
    if (!request) throw new Error('ZAP history contains a non-GET request');
    const url = request[1]!;
    if (message.type === 0) {
      if (!placeholderAllowed(url, allowed) || status.trim() !== 'HTTP/1.0 0' || message.rtt !== 0 || message.responseBody ||
          message.responseHeader.split(/\r?\n/).some((line, index) => index > 0 && line.trim())) throw new Error('Unexpected ZAP history placeholder');
      placeholders++;
      continue;
    }
    const code = /^HTTP\/[12](?:\.[01])? ([1-5]\d{2})(?: |$)/.exec(status);
    if (!matches(url) || !code) throw new Error('ZAP history outside approved scope');
    const type = /^content-type:\s*([^\r\n]+)/im.exec(message.responseHeader)?.[1] ?? '';
    real.push({ url, body: message.responseBody, status: Number(code[1]), contentType: type });
  }
  if (real.length > maxRequests || placeholders > 10) throw new Error('ZAP request limit exceeded');
  return { real, placeholders };
}

export async function readHistory(call: Call, scope: string[], matches: (url: string) => boolean, maxRequests: number) {
  const count = z.object({ numberOfMessages: number }).parse(await call('core/view/numberOfMessages')).numberOfMessages;
  if (count > Math.min(MAX_HISTORY, maxRequests + 10)) throw new Error('ZAP history limit exceeded');
  const messages: Message[] = [];
  for (let offset = 0; offset < count; offset += 10) {
    const page = z.object({ messages: z.array(messageSchema).max(10) }).parse(await call('core/view/messages', { start: String(offset), count: '10' }));
    messages.push(...page.messages);
  }
  if (messages.length !== count) throw new Error('Incomplete ZAP history');
  return inspectHistory(messages, scope, matches, maxRequests);
}

async function ensureFresh(call: Call) {
  const count = z.object({ numberOfMessages: number }).parse(await call('core/view/numberOfMessages')).numberOfMessages;
  const scans = z.object({ scans: z.array(z.unknown()) }).parse(await call('ascan/view/scans')).scans;
  const queued = z.object({ recordsToScan: number }).parse(await call('pscan/view/recordsToScan')).recordsToScan;
  if (count !== 0 || queued !== 0 || scans.length !== 0) throw new InputError('LAB_BUSY', 'Reset the dedicated ZAP session in Testing Lab before this test');
  const { scanners } = z.object({ scanners: z.array(z.object({ enabled: z.union([z.boolean(), z.enum(['true','false'])]) })).max(2000) }).parse(await call('pscan/view/scanners'));
  const enabled = scanners.filter(scanner => scanner.enabled === true || scanner.enabled === 'true').length;
  const { scanOnlyInScope } = z.object({ scanOnlyInScope: z.union([z.boolean(), z.enum(['true','false'])]) }).parse(await call('pscan/view/scanOnlyInScope'));
  if (!enabled || scanOnlyInScope === true || scanOnlyInScope === 'true') throw new InputError('LAB_CONFIGURATION', 'Enable passive rules and disable scope-only filtering');
  return enabled;
}

async function access(call: Call, target: string) {
  const response = await call('core/action/accessUrl', { url: target, followRedirects: 'false' });
  if (!z.union([z.array(z.unknown()).min(1), z.object({ accessUrl: z.array(z.unknown()).min(1) })]).safeParse(response).success) throw new Error('ZAP request did not complete');
}

async function finishAlerts(call: Call, signal: AbortSignal, scope: string[], matches: (url: string) => boolean, maxRequests: number, runId: string, mode: 'zap-crawl' | 'zap-active') {
  while (z.object({ recordsToScan: number }).parse(await call('pscan/view/recordsToScan')).recordsToScan > 0) await delay(500, undefined, { signal });
  const history = await readHistory(call, scope, matches, maxRequests);
  const expected = z.object({ numberOfAlerts: number }).parse(await call('alert/view/numberOfAlerts')).numberOfAlerts;
  if (expected > 1000) throw new Error('ZAP alert limit exceeded');
  const { alerts } = z.object({ alerts: z.array(z.object({ url: z.string().max(4096), pluginId: z.string() }).passthrough()).max(1000) }).parse(await call('alert/view/alerts', { start: '0', count: '1000' }));
  if (alerts.length !== expected || z.object({ recordsToScan: number }).parse(await call('pscan/view/recordsToScan')).recordsToScan !== 0) throw new Error('Incomplete ZAP alerts');
  const latest = await readHistory(call, scope, matches, maxRequests);
  if (latest.real.length !== history.real.length || latest.placeholders !== history.placeholders) throw new Error('ZAP traffic changed while exporting alerts');
  const grouped = new Map<string, typeof alerts>();
  for (const alert of alerts) {
    if (!matches(alert.url)) throw new Error('ZAP alert outside approved scope');
    const canonical = mode === 'zap-active' ? scope[0]! : alert.url;
    const group = grouped.get(canonical) ?? [];
    group.push({ ...alert, url: canonical });
    grouped.set(canonical, group);
  }
  const rows = new Map<string, ReturnType<typeof normalizeZap>['findings'][number]>();
  for (const [canonical, group] of grouped) {
    for (const finding of normalizeZap({ alerts: group }, canonical, runId).findings) {
      const pluginId = finding.ruleId.slice(4);
      finding.fingerprint = createHash('sha256').update(JSON.stringify([mode, canonical, pluginId])).digest('hex');
      finding.relativePath = new URL(canonical).pathname.slice(1) || null;
      rows.set(finding.fingerprint, finding);
    }
  }
  return { findings: [...rows.values()], summary: { total: rows.size, duplicates: alerts.length - rows.size, requests: history.real.length, syntheticHistoryEntries: history.placeholders, visitedPages: new Set(history.real.map(row => mode === 'zap-active' ? new URL(row.url).pathname : row.url)).size } };
}

export async function runZapCrawl(call: Call, seed: string, scope: string[], runId: string, signal: AbortSignal, accessPage = (url: string) => access(call, url)) {
  const enabledRules = await ensureFresh(call);
  const allowed = new Set(scope);
  if (!allowed.has(seed) || allowed.size > 10) throw new Error('Invalid crawl scope');
  const pending = [{ url: seed, depth: 0 }];
  const visited = new Set<string>();
  while (pending.length) {
    const { url, depth } = pending.shift()!;
    if (visited.has(url)) continue;
    signal.throwIfAborted();
    if (!allowed.has(url) || depth > MAX_DEPTH || visited.size >= 10) throw new Error('Crawl limit exceeded');
    await accessPage(url);
    visited.add(url);
    const history = await readHistory(call, scope, value => visited.has(value), visited.size);
    if (history.real.length !== visited.size || new Set(history.real.map(row => row.url)).size !== visited.size) throw new Error('Unexpected duplicate crawl traffic');
    const response = history.real.find(row => row.url === url);
    if (!response) throw new Error('Crawl response missing');
    if (response.status < 200 || response.status >= 300 || !response.contentType.toLowerCase().includes('text/html') || depth === MAX_DEPTH) continue;
    for (const link of crawlLinks(response.body, url, allowed)) if (!visited.has(link)) pending.push({ url: link, depth: depth + 1 });
  }
  const normalized = await finishAlerts(call, signal, scope, value => visited.has(value), visited.size, runId, 'zap-crawl');
  if (normalized.summary.requests !== visited.size || normalized.summary.visitedPages !== visited.size) throw new Error('Incomplete crawl history');
  return { ...normalized, summary: { ...normalized.summary, enabledRules, approvedPages: allowed.size, maxDepth: MAX_DEPTH } };
}

export async function runZapActive(call: Call, target: string, runId: string, signal: AbortSignal) {
  const enabledRules = await ensureFresh(call);
  const contextName = 'appsec-' + randomUUID();
  const scanPolicyName = contextName;
  const action = async (endpoint: string, params: Record<string, string> = {}, requestSignal?: AbortSignal) => {
    actionResult.parse(await call(endpoint, params, requestSignal));
  };
  const scannerOptions = [
    ['TargetParamsInjectable', 'Integer', '1'], // query string only, verified against ZAP 2.17.1
    ['TargetParamsEnabledRPC', 'Integer', '0'],
    ['AddQueryParam', 'Boolean', 'false'],
    ['ThreadPerHost', 'Integer', '1'],
    ['DelayInMs', 'Integer', '250'],
    ['MaxScanDurationInMins', 'Integer', '1'],
    ['MaxRuleDurationInMins', 'Integer', '1'],
  ] as const;
  const oldMode = z.object({ mode: z.enum(['safe','protect','standard','attack']) }).parse(await call('core/view/mode')).mode;
  if (oldMode === 'attack') throw new InputError('LAB_CONFIGURATION', 'Disable ZAP attack mode before using the lab');
  const contexts = z.object({ contextList: z.array(z.string()) }).parse(await call('context/view/contextList')).contextList;
  if (contexts.some(name => name !== 'Default Context')) throw new InputError('LAB_CONFIGURATION', 'Use a fresh dedicated ZAP session with only the default context');
  if (contexts.length) {
    const context = z.object({ context: z.object({ includeRegexs: z.string(), excludeRegexs: z.string() }) }).parse(await call('context/view/context', { contextName: 'Default Context' })).context;
    if (context.includeRegexs !== '[]' || context.excludeRegexs !== '[]') throw new InputError('LAB_CONFIGURATION', 'The default ZAP context must be empty');
  }
  const previousOptions = new Map<string, string>();
  let contextCreated = false, policyCreated = false, attempted = false, finished = false;
  let scanId: string | undefined;
  async function cleanup() {
    const cleanupSignal = AbortSignal.timeout(15000);
    if (attempted && !finished) {
      await action(scanId ? 'ascan/action/stop' : 'ascan/action/stopAllScans', scanId ? { scanId } : {}, cleanupSignal);
      // The service is dedicated; never loosen protected mode while attack jobs remain active.
      const scans = z.object({ scans: z.array(z.object({ state: z.string() })) }).parse(await call('ascan/view/scans', {}, cleanupSignal)).scans;
      if (scans.some(scan => !['FINISHED', 'STOPPED'].includes(scan.state.toUpperCase()))) throw new Error('ZAP did not stop; dispose of the isolated service');
    }
    if (policyCreated) await action('ascan/action/removeScanPolicy', { scanPolicyName }, cleanupSignal);
    if (contextCreated) await action('context/action/removeContext', { contextName }, cleanupSignal);
    for (const [option, kind] of scannerOptions) {
      const previous = previousOptions.get(option);
      if (previous !== undefined) await action('ascan/action/setOption' + option, { [kind]: previous }, cleanupSignal);
    }
    await action('core/action/setMode', { mode: oldMode }, cleanupSignal);
  }
  try {
    const { contextId } = z.object({ contextId: z.string().regex(/^\d+$/) }).parse(await call('context/action/newContext', { contextName }));
    contextCreated = true;
    const url = new URL(target);
    // ZAP context membership strips the query string before applying the regex.
    const regex = '^' + escapeRegex(url.origin + url.pathname) + '$';
    await action('context/action/includeInContext', { contextName, regex });
    await action('context/action/setContextInScope', { contextName, booleanInScope: 'true' });
    await action('core/action/setMode', { mode: 'protect' });
    if (z.object({ mode: z.string() }).parse(await call('core/view/mode')).mode !== 'protect') throw new Error('ZAP protected mode not enabled');
    await action('ascan/action/addScanPolicy', { scanPolicyName, alertThreshold: 'MEDIUM', attackStrength: 'LOW' });
    policyCreated = true;
    await action('ascan/action/disableAllScanners', { scanPolicyName });
    await action('ascan/action/enableScanners', { ids: ACTIVE_RULE, scanPolicyName });
    await action('ascan/action/setScannerAttackStrength', { id: ACTIVE_RULE, attackStrength: 'LOW', scanPolicyName });
    await action('ascan/action/setScannerAlertThreshold', { id: ACTIVE_RULE, alertThreshold: 'MEDIUM', scanPolicyName });
    const scanners = z.object({ scanners: z.array(z.object({ id: z.string(), enabled: z.string(), attackStrength: z.string(), alertThreshold: z.string() })) }).parse(await call('ascan/view/scanners', { scanPolicyName })).scanners.filter(scanner => scanner.enabled === 'true');
    if (scanners.length !== 1 || scanners[0]?.id !== ACTIVE_RULE || scanners[0]?.attackStrength !== 'LOW' || scanners[0]?.alertThreshold !== 'MEDIUM') throw new Error('Unexpected ZAP active scan policy');
    for (const [option, kind, value] of scannerOptions) {
      const schema = z.object({ [option]: z.string() });
      const previous = schema.parse(await call('ascan/view/option' + option))[option]!;
      previousOptions.set(option, previous);
      await action('ascan/action/setOption' + option, { [kind]: value });
      if (schema.parse(await call('ascan/view/option' + option))[option] !== value) throw new Error('ZAP active scan limit not applied');
    }
    await access(call, target);
    const initial = await readHistory(call, [target], value => value === target, 1);
    if (initial.real.length !== 1 || initial.real[0]!.status < 200 || initial.real[0]!.status >= 300) throw new Error('Active test requires a successful approved GET response');
    attempted = true;
    const started = Date.now();
    scanId = z.object({ scan: z.string().regex(/^\d+$/) }).parse(await call('ascan/action/scan', { url: target, recurse: 'false', inScopeOnly: 'true', contextId, scanPolicyName, method: 'GET', postData: '' })).scan;
    for (;;) {
      if (Date.now() - started > 55000) throw new Error('ZAP active scan time limit exceeded');
      const count = z.object({ numberOfMessages: number }).parse(await call('core/view/numberOfMessages')).numberOfMessages;
      if (count > MAX_ACTIVE_REQUESTS) throw new Error('ZAP active scan request limit exceeded');
      const status = z.object({ status: number }).parse(await call('ascan/view/status', { scanId })).status;
      if (status === 100) break;
      if (status > 100) throw new Error('Invalid ZAP progress');
      await delay(250, undefined, { signal });
    }
    const scans = z.object({ scans: z.array(z.object({ id: z.string(), state: z.string() })) }).parse(await call('ascan/view/scans')).scans;
    if (!scans.some(scan => scan.id === scanId && scan.state.toUpperCase() === 'FINISHED')) throw new Error('ZAP active scan did not finish normally');
    finished = true;
    const result = await finishAlerts(call, signal, [target], value => activeUrlMatches(value, target), MAX_ACTIVE_REQUESTS, runId, 'zap-active');
    if (result.summary.requests < 2) throw new Error('No active test requests observed');
    return { ...result, summary: { ...result.summary, enabledRules, activeRules: 1, activeRequests: result.summary.requests - 1 } };
  } finally { await cleanup(); }
}
