import { z } from 'zod';
import type { PdfOptions } from '@appsec/shared';
import type { AiService } from '../ai/service.js';
import type { SummaryFormat } from '../ai/providers.js';
import { InputError } from '../projects/source.js';
import type { ScanReport } from './service.js';

// Only numeric aggregates and fixed vocabulary cross the inference boundary.
// The model edits by selection. Free-form provider output never enters a PDF.
export function summaryChoices(report: ScanReport, options: PdfOptions) {
  const technical = options.kind === 'technical';
  const active = report.findings.filter(row => row.reviewStatus !== 'false_positive');
  const urgent = active.filter(row => row.severity === 'critical' || row.severity === 'high');
  const confirmed = report.counts.review.confirmed;
  const pending = report.counts.review.unreviewed;
  const choices: Record<string, string[]> = {};
  if (urgent.length) {
    const critical = urgent.filter(row => row.severity === 'critical').length;
    choices.overview = [
      `High or critical flags excluding false positives: ${urgent.length}.`,
      `After excluding false positives, ${critical} critical and ${urgent.length - critical} high flags remain.`,
      `Of ${active.length} non-dismissed findings, ${urgent.length} have high or critical severity.`,
    ];
  } else if (active.length) {
    choices.overview = [
      `Reported findings: ${report.counts.total}. Confirmed: ${confirmed}. Awaiting review: ${pending}.`,
      `Review status: ${pending} pending, ${confirmed} confirmed, ${report.counts.review.false_positive} false positives.`,
      'No high or critical findings remain after excluding false positives.',
    ];
  } else {
    choices.overview = report.counts.total ? [
      'All reported findings were marked false positives.',
      `Reviewers dismissed all reported findings as false positives (${report.counts.total}).`,
    ] : [
      'No findings were reported by the available checks.',
      'The recorded results contain no findings.',
    ];
  }
  const focus = urgent.length ? urgent : active;
  const scope = urgent.length ? 'high or critical' : 'non-dismissed';
  const dependencies = focus.filter(row => ['npm-audit', 'osv-scanner'].includes(row.scannerId)).length;
  const code = focus.filter(row => row.scannerId === 'semgrep').length;
  const secrets = focus.filter(row => row.scannerId === 'gitleaks').length;
  const detail: string[] = [];
  if (dependencies) detail.push(`Dependency flags (${scope}): ${dependencies}.`);
  if (code) detail.push(`Code flags (${scope}): ${code}.`);
  if (secrets) detail.push('Potential credential exposure warrants prompt review.');
  const diff = options.comparison && report.comparison;
  if (diff && diff.comparableScanners.length && diff.sameBranch) {
    const before = diff.unchangedCount + diff.notObservedCount;
    const after = diff.unchangedCount + diff.newCount;
    detail.push(`Comparable checks went from ${before} to ${after} findings.`,
      `Comparable checks: ${diff.unchangedCount} matches persisted, ${diff.notObservedCount} were absent.`);
  }
  if (detail.length < 2) detail.push(
    'Multiple checks can flag the same issue.',
    technical ? 'Verify scanner scope before interpreting the results.' : 'Coverage is limited to the selected checks.',
  );
  choices.scope = report.complete ? detail : [
    'Coverage was incomplete. Risk may be understated.',
    'The scan was incomplete. Check missing results before drawing conclusions.',
  ];
  const actions = [
    technical ? 'Repeat equivalent checks after changes and inspect the evidence.' : 'Schedule a follow-up review with the owner.',
    active.length ? 'Assign owners and verify remediation through retesting.' : 'Review coverage before making a release decision.',
  ];
  if (urgent.length) actions.splice(0, 2, 'Prioritize critical and high risks for validation.',
    technical ? 'Validate severe flags in context and rerun affected checks.' :
      'Assign owners to the highest risks and track verification.');
  if (technical && dependencies) actions.push('Check affected versions and retest after dependency changes.');
  if (technical && code) actions.push('Review flagged code in context and add regression tests.');
  if (secrets) actions.push('Verify exposure and rotate confirmed compromised credentials.');
  choices.action = actions;
  return choices;
}

export async function composeSummary(ai: AiService, report: ScanReport, options: PdfOptions,
  signal: AbortSignal, previous: number[] = []) {
  const choices = summaryChoices(report, options);
  const fields = Object.keys(choices);
  const format: SummaryFormat = {
    type: 'object', additionalProperties: false, required: fields,
    properties: Object.fromEntries(Object.entries(choices).map(([field, variants], i) => [
      field, { type: 'string', enum: variants.filter((_, index) => index !== previous[i]) },
    ])),
  };
  const context = JSON.stringify({
    audience: options.kind, complete: report.complete, severity: report.counts.severity,
    review: report.counts.review, prioritySet: 'High and critical if present, otherwise all, excluding false positives',
    choices: Object.fromEntries(fields.map(key => [key, format.properties[key]!.enum])),
  });
  const result = await ai.pdfSummary(report.scanId, context, format, signal);
  try {
    const selected = z.record(z.string(), z.string()).parse(JSON.parse(result ?? ''));
    if (Object.keys(selected).length !== fields.length) throw new Error();
    return fields.map(field => {
      const sentence = selected[field];
      if (!sentence || !format.properties[field]!.enum.includes(sentence)) throw new Error();
      return { selected: sentence, variants: choices[field]! };
    });
  } catch {
    throw new InputError('AI_INVALID', 'Ollama returned an invalid summary. Retry or export without it.', 502);
  }
}
