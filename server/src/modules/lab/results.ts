import { createHash, randomUUID } from 'node:crypto';
import { z } from 'zod';
import { zapRuleDetails } from '@appsec/shared';
import { mergeZapObservations, zapObservation } from './zap-details.js';
import { stripVTControlCharacters } from 'node:util';
import type { findings } from '../../db/schema/index.js';

type Finding = typeof findings.$inferInsert;
const fingerprint = (...values: unknown[]) => createHash('sha256').update(JSON.stringify(values)).digest('hex');
const alertSchema = z.object({
  pluginId: z.string().regex(/^\d{1,10}$/), url: z.string().max(512),
  risk: z.enum(['High', 'Medium', 'Low', 'Informational']), alertRef: z.unknown().optional(), param: z.unknown().optional(), evidence: z.unknown().optional(), cweid: z.string().regex(/^-?\d{1,8}$/).optional(),
});
const zapMessageSchema = z.object({
  type: z.coerce.number().int(), rtt: z.coerce.number().int().nonnegative(),
  requestHeader: z.string().max(65536), responseHeader: z.string().max(65536),
  requestBody: z.string().max(0), responseBody: z.string().max(8 * 1024 * 1024),
});

// ZAP 2.17 also creates a type-0 placeholder for the site-tree root. It has
// no response, no latency and no body. Only that synthetic root is permitted.
export function validateZapHistory(data: unknown, target: string, expectedCount: number) {
  const { messages } = z.object({ messages: z.array(zapMessageSchema).min(1).max(2) }).parse(data);
  if (messages.length !== expectedCount) throw new Error('ZAP history count mismatch');
  const origin = new URL(target).origin;
  let realRequests = 0;
  let placeholders = 0;
  for (const message of messages) {
    const request = message.requestHeader.split(/\r?\n/, 1)[0] ?? '';
    const status = message.responseHeader.split(/\r?\n/, 1)[0] ?? '';
    if (message.type === 0) {
      if (![`GET ${origin} HTTP/1.1`, `GET ${origin}/ HTTP/1.1`].includes(request) ||
          status.trim() !== 'HTTP/1.0 0' || message.rtt !== 0 || message.responseBody !== '' ||
          message.responseHeader.split(/\r?\n/).some((line, index) => index > 0 && line.trim())) throw new Error('Unexpected ZAP placeholder');
      placeholders++;
      continue;
    }
    if (request !== `GET ${target} HTTP/1.1` || !/^HTTP\/1\.[01] [1-5]\d{2}(?: |$)/.test(status)) throw new Error('Unexpected ZAP traffic');
    realRequests++;
  }
  if (realRequests !== 1 || placeholders > 1) throw new Error('Unexpected number of ZAP requests');
  return { requests: realRequests, syntheticHistoryEntries: placeholders };
}

export function normalizeZap(data: unknown, target: string, runId: string) {
  const { alerts } = z.object({ alerts: z.array(alertSchema).max(2000) }).parse(data);
  const rows = new Map<string, Finding>();
  for (const alert of alerts) {
    if (alert.url !== target) throw new Error('ZAP alert outside exact target');
    const key = fingerprint('zap-passive', target, alert.pluginId);
    const previous = rows.get(key);
    const rule = zapRuleDetails(`zap:${alert.pluginId}`)!;
    const observed = zapObservation(target, alert.pluginId, alert.alertRef, alert.param, alert.evidence);
    const observation = previous?.zapObservation ? mergeZapObservations(previous.zapObservation, observed) : observed;
    const severity = alert.risk === 'Informational' ? 'info' : alert.risk.toLowerCase() as 'high' | 'medium' | 'low';
    const rank = ['info', 'low', 'medium', 'high'];
    const keepPrevious = previous && rank.indexOf(previous.severity) > rank.indexOf(severity);
    const identifiers = [...new Set([...(previous?.identifiers ?? []), ...(alert.cweid && Number(alert.cweid) > 0 ? [`CWE-${alert.cweid}`] : [])])];
    rows.set(key, {
      id: previous?.id ?? randomUUID(), scannerRunId: runId, fingerprint: key, ruleId: `zap:${alert.pluginId}`,
      severity: keepPrevious ? previous.severity : severity,
      originalSeverity: keepPrevious ? previous.originalSeverity : alert.risk, category: 'dast', title: rule.title,
      description: rule.description,
      confidence: 'scanner-reported', identifiers, redactedEvidence: '[REDACTED]', zapObservation: observation,
    });
  }
  return { findings: [...rows.values()], summary: { total: rows.size, duplicates: alerts.length - rows.size, requests: 1 } };
}

const item = z.object({ section: z.string().max(80), title: z.string().max(10000) });
const scorecard = z.object({
  version: z.string().regex(/^v?\d+\.\d+\.\d+$/),
  high: z.array(item).max(3000), warning: z.array(item).max(3000),
  info: z.array(item).max(3000), secure: z.array(item).max(3000), hotspot: z.array(item).max(3000),
});
export function normalizeMobSf(data: unknown, version: string, artifactHash: string, runId: string) {
  const report = scorecard.parse(data);
  if (report.version.replace(/^v/, '') !== version) throw new Error('Unapproved MobSF version');
  const rows: Finding[] = [];
  const groups = [['high', 'high'], ['warning', 'medium'], ['info', 'info'], ['hotspot', 'unknown']] as const;
  const seen = new Set<string>();
  for (const [original, severity] of groups) {
    for (const entry of report[original]) {
      // Do not store scanner titles/descriptions; they can embed source and credentials.
      const key = fingerprint('mobsf-static', artifactHash, original, entry.section, entry.title);
      if (seen.has(key)) continue;
      seen.add(key);
      const knownSections = ['code', 'permissions', 'certificate', 'network', 'manifest', 'binary', 'macho', 'trackers', 'firebase', 'urls', 'secrets', 'files', 'domains'];
      const section = knownSections.includes(entry.section) ? entry.section : 'other';
      rows.push({ id: randomUUID(), scannerRunId: runId, fingerprint: key, ruleId: `mobsf:${section}`,
        category: 'mobile', severity, originalSeverity: original, title: `MobSF ${section} observation`,
        description: 'Review the corresponding scorecard observation in the isolated MobSF lab.',
        confidence: 'scanner-reported', identifiers: [], redactedEvidence: '[REDACTED]' });
    }
  }
  return { findings: rows, summary: { total: rows.length, checked: report.high.length + report.warning.length + report.info.length + report.hotspot.length + report.secure.length, secure: report.secure.length } };
}

export function normalizeExpoDoctor(stdout: string, code: number) {
  const clean = stripVTControlCharacters(stdout);
  const match = clean.match(/(?:^|\n)(\d+)\/(\d+) checks passed\b/);
  if (!match || ![0, 1].includes(code)) throw new Error('Expo Doctor output unavailable or incomplete');
  const passed = Number(match[1]), checked = Number(match[2]);
  if (!Number.isSafeInteger(checked) || checked < 1 || checked > 1000 || passed > checked || (code === 0) !== (passed === checked)) throw new Error('Expo Doctor inconsistent output');
  return { findings: [] as Finding[], summary: { total: 0, diagnosticChecks: checked, diagnosticPassed: passed, diagnosticFailed: checked - passed } };
}
