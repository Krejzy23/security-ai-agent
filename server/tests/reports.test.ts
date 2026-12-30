import { afterEach, beforeEach, describe, expect, it } from 'vitest';
import { randomUUID } from 'node:crypto';
import { request } from 'node:http';
import { eq } from 'drizzle-orm';
import { pdfContentSchema, type PdfOptions, reportSummarySchema, comparisonScanOptionsSchema, projectTrendSchema } from '@appsec/shared';
import pino from 'pino';
import { openDatabase } from '../src/db/client.js';
import type { AppDatabase } from '../src/db/client.js';
import { applyMigrations } from '../src/db/migration.js';
import { projects, scans, scannerRuns, findings } from '../src/db/schema/index.js';
import { parseConfig } from '../src/config/index.js';
import { preparePdf } from '../src/modules/reports/pdf.js';
import { VulnerabilityService } from '../src/modules/vulnerabilities/service.js';
import { ReportService, renderMarkdown } from '../src/modules/reports/service.js';
import { projectTrend } from '../src/modules/reports/trend.js';
import { createApp } from '../src/app.js';

describe('scan reporting', () => {
  let database: AppDatabase;
  let service: ReportService;
  let project: string;
  const config = parseConfig({ OPENAI_API_KEY: 'synthetic-server-key' });
  beforeEach(() => {
    database = openDatabase(':memory:');
    applyMigrations(database);
    service = new ReportService(database, config);
    project = randomUUID();
    database.db.insert(projects).values({ id: project, name: '<img src=x onerror=alert(1)>', sourceType: 'local', sourceReference: '/private/secret/project', createdAt: '2026-01-01', updatedAt: '2026-01-01' }).run();
  });
  afterEach(() => database.close());
  function scan(date: string, status: 'completed' | 'failed' | 'running' = 'completed', branch: string | null = null, selectedScanners = ['npm-audit', 'semgrep']) {
    const id = randomUUID();
    database.db.insert(scans).values({ id, projectId: project, mode: 'static', status, selectedScanners, sourceBranch: branch, createdAt: date }).run();
    return id;
  }
  function run(scanId: string, scannerId: string, version: string, status: 'completed' | 'failed' = 'completed') {
    const id = randomUUID();
    database.db.insert(scannerRuns).values({ id, scanId, scannerId, version, status, safeError: status === 'failed' ? 'Scanner failed' : null }).run();
    return id;
  }
  function finding(runId: string, fingerprint: string, title = 'Fixture vulnerability') {
    const id = randomUUID();
    database.db.insert(findings).values({ id, scannerRunId: runId, fingerprint, ruleId: 'fixture-rule', category: 'sca', severity: 'high', originalSeverity: 'HIGH', title,
      description: 'Untrusted [text](https://bad.invalid) and synthetic-server-key', relativePath: '/private/sensitive.js', redactedEvidence: 'SYNTHETIC_RAW_SECRET', reviewStatus: 'confirmed', identifiers: ['CWE-79'], packageName: 'fixture-package', packageVersion: '1.2.3' }).run();
    return id;
  }
  const defaults:PdfOptions={kind:'technical',privacy:'anonymous',priorities:true,comparison:true,locations:true};
  function document(id:string,options:Partial<PdfOptions>={},baseline?:string){
    return pdfContentSchema.parse(preparePdf(database,service,new VulnerabilityService(database,config),id,
      {...defaults,...options},baseline));
  }

  it('uses a strict allowlist for portfolio reports including technical fields, baseline and Fix plan',()=>{
    const earlier=scan('2026-03-01','completed','PRIVATE_BRANCH');
    const before=run(earlier,'semgrep','1.0');
    finding(before,'PRIVATE_FINGERPRINT','PRIVATE_OLD');
    const current=scan('2026-03-02','completed','PRIVATE_BRANCH');
    const check=run(current,'semgrep','1.0');
    const id=finding(check,'PRIVATE_ID','PRIVATE_TITLE · user@example.test');
    database.db.update(findings).set({relativePath:'src/PRIVATE_OWNER/fixture.ts',line:88}).where(eq(findings.id,id)).run();
    database.db.update(scans).set({sourceRevision:'PRIVATE_COMMIT',sourceError:null}).where(eq(scans.id,current)).run();
    run(current,'npm-audit','PRIVATE_VERSION','failed');
    for(const kind of ['executive','technical'] as const){
      const data=document(current,{kind},earlier);
      const encoded=JSON.stringify(data);
      expect(encoded).not.toMatch(/PRIVATE_|sensitive|example.test|fixture-package|fixture-rule|<img|bad.invalid|2026-03|synthetic-server-key|SYNTHETIC_RAW_SECRET/);
      expect(encoded).not.toContain(project);
      expect(encoded).not.toContain(earlier);
      expect(encoded).not.toContain(current);
      expect(encoded).not.toContain(id);
      expect(data.coverage).toContain('Incomplete');
      expect(data.metrics.map(item=>item.value)).toEqual([1,0,1,0]);
      expect(encoded).toContain('Not observed again');
      expect(encoded).toContain('Human closures recorded against this comparison: 0');
    }
    const internal=JSON.stringify(document(current,{privacy:'internal'}));
    expect(internal).toContain('PRIVATE_TITLE');
    expect(internal).toContain('src/PRIVATE_OWNER/fixture.ts:88');
    expect(internal).not.toMatch(/SYNTHETIC_RAW_SECRET|synthetic-server-key|bad.invalid/);
    const limited=JSON.stringify(document(current,{privacy:'internal',locations:false,comparison:false,priorities:false}));
    expect(limited).not.toMatch(/PRIVATE_OWNER|Change since baseline|Fix plan · current/);
  });

  it('counts explicit retest resolutions only for the selected pair and shows the same ranked npm plan',()=>{
    const earlier=scan('2026-02-01','completed','main',['npm-audit']);
    const runId=run(earlier,'npm-audit','1.0');
    for(let i=1;i<=4;i++){
      const id=finding(runId,'fp'+i);
      database.db.update(findings).set({packageName:'fixture-'+i,ruleId:'npm:'+i,
        relativePath:'node_modules/fixture-'+i}).where(eq(findings.id,id)).run();
    }
    const before=document(earlier,{kind:'executive'});
    expect(before.sections.find(s=>s.heading.startsWith('Fix plan'))?.rows.length).toBe(3);
    const later=scan('2026-02-02','completed','main',['npm-audit']);
    run(later,'npm-audit','1.0');
    const workflow=new VulnerabilityService(database,config);
    const candidate=workflow.comparisonResolution(later,earlier).entries[0]!;
    expect(candidate.eligible).toBe(true);
    workflow.resolveComparison(later,{previousScanId:earlier,targets:[{findingId:candidate.findingId,expectedUpdatedAt:null}]});
    expect(JSON.stringify(document(later,{},earlier))).toContain('Human closures recorded against this comparison: 1');
    const newest=scan('2026-02-03','completed','main',['npm-audit']);
    run(newest,'npm-audit','1.0');
    expect(JSON.stringify(document(newest,{},earlier))).toContain('Human closures recorded against this comparison: 0');
  });
  it('distinguishes partial checks and cross-branch results from verified fixes',()=>{
    const first=scan('2026-03-01','completed','base',['semgrep']);
    finding(run(first,'semgrep','1'),'before');
    const next=scan('2026-03-02','completed','feature',['semgrep']);
    const retest=run(next,'semgrep','1');
    expect(JSON.stringify(document(next,{},first))).toContain('Different branches');
    database.db.update(scannerRuns).set({summary:{exceptions:1}}).where(eq(scannerRuns.id,retest)).run();
    const partial=JSON.stringify(document(next,{},first));
    expect(partial).toContain('No comparable results');
    expect(partial).toContain('Incomplete checks');
    expect(partial).not.toContain('Human closures recorded');
    expect(()=>document(next,{},next)).toThrow();
    expect(()=>document(scan('2026-04-01','running'))).toThrow();
  });

  it('never silently substitutes an intervening scan when the original is removed', () => {
    const source = scan('2026-02-01', 'completed', 'main', ['semgrep']);
    const baselineFinding = finding(run(source, 'semgrep', '1'), 'absent');
    scan('2026-02-02', 'completed', 'main', ['semgrep']);
    const current = scan('2026-02-03', 'completed', 'main', ['semgrep']);
    run(current, 'semgrep', '1');
    database.db.update(scans).set({ retestOf: source }).where(eq(scans.id, current)).run();
    const summary = reportSummarySchema.parse(service.build(current));
    expect(summary.retestOf).toBe(source);
    expect(summary.comparison?.notObservedFindings[0]?.findingId).toBe(baselineFinding);
    database.db.delete(findings).where(eq(findings.id, baselineFinding)).run();
    database.db.delete(scannerRuns).where(eq(scannerRuns.scanId, source)).run();
    database.db.delete(scans).where(eq(scans.id, source)).run();
    expect(service.build(current).comparison).toBeNull();
    expect(() => service.build(current, source)).toThrow('earlier');
  });

  it('pins retests to their original scan and distinguishes recurrence, new evidence and lost coverage', () => {
    const original = scan('2026-03-01');
    finding(run(original, 'semgrep', '1.0'), 'coverage-gap');
    const before = run(original, 'npm-audit', '10.0');
    finding(before, 'returning');
    finding(before, 'persistent');
    finding(before, 'patched');
    const middle = scan('2026-03-02');
    finding(run(middle, 'npm-audit', '10.0'), 'persistent');
    const current = scan('2026-03-03');
    database.db.update(scans).set({ retestOf: original, sourceRevision: 'b'.repeat(40) }).where(eq(scans.id, current)).run();
    database.db.update(scans).set({ sourceRevision: 'a'.repeat(40) }).where(eq(scans.id, original)).run();
    const after = run(current, 'npm-audit', '10.0');
    const returned = finding(after, 'returning');
    finding(after, 'persistent');
    finding(after, 'fresh');
    run(current, 'semgrep', '2.0');
    const report = reportSummarySchema.parse(service.build(current));
    expect(report.comparison).toMatchObject({ previousScanId: original, previousRevision: 'a'.repeat(40), currentRevision: 'b'.repeat(40),
      returningIds: [returned], notObservedCount: 1, newCount: 1, unchangedCount: 2,
      inconclusiveFindings: [expect.objectContaining({ scannerId: 'semgrep' })] });
    expect(report.comparison?.coverage.find(row => row.scannerId === 'semgrep')).toMatchObject({ before: '1.0', after: '2.0', reason: 'Scanner version changed' });
    expect(report.comparison?.notObservedFindings.map(row => row.fingerprint)).toEqual(['patched']);
    expect(service.build(current, middle).comparison?.returningIds).toEqual([returned]);
    expect(service.build(current, middle).comparison?.previousScanId).toBe(middle);
    expect(service.build(middle).comparison?.returningIds).toEqual([]);
  });

  it('explains changed adapter revisions and does not treat the absence as a verified fix', () => {
    const first = scan('2026-03-16', 'completed', 'main', ['semgrep']);
    finding(run(first, 'semgrep', '1.2'), 'original');
    const second = scan('2026-03-17', 'completed', 'main', ['semgrep']);
    const runId = run(second, 'semgrep', '1.2');
    database.db.update(scannerRuns).set({ summary: { adapterRevision: 2 } }).where(eq(scannerRuns.id, runId)).run();
    const compared = service.build(second).comparison!;
    expect(compared.coverage[0]?.reason).toBe('Adapter revision changed');
    expect(compared.inconclusiveFindings).toHaveLength(1);
    expect(compared.notObservedFindings).toHaveLength(0);
  });

  it('explains partial checks and missing runs without inferring a fix', () => {
    const baseline = scan('2026-03-10');
    finding(run(baseline, 'semgrep', '1'), 'exception');
    finding(run(baseline, 'npm-audit', '2'), 'unavailable');
    const current = scan('2026-03-11', 'failed');
    const check = run(current, 'semgrep', '1');
    database.db.update(scannerRuns).set({ summary: { exceptions: 1 } }).where(eq(scannerRuns.id, check)).run();
    const result = reportSummarySchema.parse(service.build(current)).comparison!;
    expect(result.inconclusiveFindings).toHaveLength(2);
    expect(result.notObservedFindings).toEqual([]);
    expect(result.coverage.map(row => row.reason)).toEqual(['Missing retest run', 'Retest: incomplete checks']);
    expect(renderMarkdown(service.build(current))).toContain('Inconclusive baseline findings: 2');
  });

  it('keeps observations unverified if source preparation failed despite a completed tool', () => {
    const baseline = scan('2026-03-20', 'completed', null, ['semgrep']);
    finding(run(baseline, 'semgrep', '1'), 'may-still-exist');
    const current = scan('2026-03-21', 'failed', null, ['semgrep']);
    run(current, 'semgrep', '1');
    database.db.update(scans).set({ sourceError: 'Source unavailable' }).where(eq(scans.id, current)).run();
    const comparison = service.build(current).comparison!;
    expect(comparison.comparableScanners).toEqual([]);
    expect(comparison.inconclusiveFindings).toHaveLength(1);
    expect(comparison.notObservedCount).toBe(0);
  });

  it('does not infer recurrence from a failed check, a changed version or another branch', () => {
    for (const [day, branch, version, status] of [
      ['01', null, '1', 'completed'], ['02', null, '1', 'failed'],
      ['03', 'elsewhere', '1', 'completed'], ['04', null, '2', 'completed'],
      ['05', null, '1', 'completed'],
    ] as const) {
      const current = scan('2026-04-' + day, status, branch, ['semgrep']);
      const runId = run(current, 'semgrep', version, status);
      if (day === '01' || day === '05') finding(runId, 'continuous');
      if (day === '05') expect(service.build(current).comparison?.returningIds).toEqual([]);
    }
  });

  it('tracks historical counts by scanner and distinguishes incomplete runs from zero findings', () => {
    const first = scan('2026-01-01');
    const second = scan('2026-01-02', 'failed');
    const third = scan('2026-01-03', 'completed', null, ['npm-audit']);
    scan('2026-01-04', 'running');
    const original = run(first, 'npm-audit', '10.9.8');
    finding(original, 'original');
    const semgrep = run(first, 'semgrep', '1.190.0');
    finding(semgrep, 'semgrep');
    const partialNpm = run(second, 'npm-audit', '10.9.8');
    const failed = run(second, 'semgrep', '1.190.0', 'failed');
    finding(failed, 'failed-output');
    const clean = run(third, 'npm-audit', '10.9.8');
    for (const id of [original, semgrep, partialNpm, clean]) {
      database.db.update(scannerRuns).set({ summary: { adapterRevision: 1 } }).where(eq(scannerRuns.id, id)).run();
    }
    const trend = projectTrendSchema.parse(projectTrend(database, project));
    expect(trend.scans.map(row => row.scanId)).toEqual([first, second, third]);
    expect(trend.scans[0]?.all?.counts).toMatchObject({ total: 2, high: 2 });
    expect(trend.scans[1]?.all).toBeNull();
    expect(trend.scans[1]?.scanners).toEqual([
      expect.objectContaining({ scannerId: 'npm-audit', measurement: expect.objectContaining({ counts: expect.objectContaining({ total: 0 }) }) }),
      { scannerId: 'semgrep', measurement: null },
    ]);
    expect(trend.scans[2]?.all?.counts.total).toBe(0);
    expect(trend.scans[2]?.all?.coverage).toEqual([{ scannerId: 'npm-audit', version: '10.9.8', adapterRevision: 1 }]);
    database.db.update(scannerRuns).set({ summary: { exceptions: 1, adapterRevision: 1 } }).where(eq(scannerRuns.id, clean)).run();
    expect(projectTrend(database, project).scans[2]?.all).toBeNull();
    expect(() => projectTrend(database, randomUUID())).toThrow('Project not found');
  });
  it('compares only matching completed scanner versions within project and branch', () => {
    const before = scan('2026-01-01');
    const after = scan('2026-01-02', 'failed');
    const old = run(before, 'npm-audit', '10.9.8');
    const previousUnchanged = finding(old, 'unchanged');
    const missing = finding(old, 'missing');
    finding(run(before, 'semgrep', '1.190.0'), 'never-claim-fixed');
    const current = run(after, 'npm-audit', '10.9.8');
    const currentUnchanged = finding(current, 'unchanged');
    const added = finding(current, 'new');
    run(after, 'semgrep', '1.190.0', 'failed');
    const report = service.build(after);
    expect(report.complete).toBe(false);
    expect(report.counts).toMatchObject({ total: 2, severity: { high: 2 }, review: { confirmed: 2 } });
    expect(report.comparison).toMatchObject({ previousScanId: before, comparableScanners: ['npm-audit'], excludedScanners: ['semgrep'], newCount: 1, unchangedCount: 1, notObservedCount: 1 });
    expect(JSON.stringify(report.comparison)).not.toContain('never-claim-fixed');
    expect(report.comparison?.unchangedFindings).toEqual([expect.objectContaining({ findingId: currentUnchanged, previousFindingId: previousUnchanged, severity: 'high', ruleId: 'fixture-rule', packageName: 'fixture-package', packageVersion: '1.2.3', identifiers: ['CWE-79'], relativePath: null })]);
    expect(report.comparison?.notObservedFindings).toEqual([expect.objectContaining({ findingId: missing, fingerprint: 'missing' })]);
    expect(report.comparison?.newFindings).toEqual([expect.objectContaining({ findingId: added, fingerprint: 'new' })]);
    expect(reportSummarySchema.parse(report).comparison?.unchangedFindings).toHaveLength(1);
    expect(renderMarkdown(report)).toContain('Still present:');
    expect(JSON.stringify(report.comparison)).not.toContain('SYNTHETIC_RAW_SECRET');
    expect(JSON.stringify(report.comparison)).not.toContain('/private/');
  });
  it('compares any chronologically ordered finished static pair from the same project and preserves the automatic baseline', () => {
    const first = scan('2026-01-01', 'completed', 'main');
    const second = scan('2026-01-02', 'completed', 'main');
    const branch = scan('2026-01-02', 'completed', 'feature');
    const newest = scan('2026-01-03', 'completed', 'main');
    const pending = scan('2026-01-04', 'running', 'main');
    const lab = scan('2026-01-01');
    database.db.update(scans).set({ mode: 'zap-passive' }).where(eq(scans.id, lab)).run();
    finding(run(first, 'npm-audit', '10.9.8'), 'old-only');
    finding(run(second, 'npm-audit', '10.9.8'), 'latest');
    finding(run(branch, 'npm-audit', '10.9.8'), 'branch-only');
    finding(run(newest, 'npm-audit', '10.9.8'), 'latest');
    const otherProject = randomUUID();
    database.db.insert(projects).values({ id: otherProject, name: 'Other', sourceType: 'local', sourceReference: '/other', createdAt: '2026-01-01', updatedAt: '2026-01-01' }).run();
    const other = scan('2026-01-01');
    database.db.update(scans).set({ projectId: otherProject }).where(eq(scans.id, other)).run();
    const options = comparisonScanOptionsSchema.parse(service.comparisonScanOptions(newest));
    expect(options.map(item => item.id)).toEqual([newest, branch, second, first]);
    expect(service.build(newest).comparison).toMatchObject({ previousScanId: second, sameBranch: true, unchangedCount: 1 });
    const custom = service.build(newest, first);
    expect(custom.comparison).toMatchObject({ previousScanId: first, sameBranch: true, previousBranch: 'main', currentBranch: 'main', newCount: 1, notObservedCount: 1, unchangedCount: 0 });
    const crossBranch = service.build(newest, branch);
    expect(crossBranch.comparison).toMatchObject({ previousScanId: branch, sameBranch: false, previousBranch: 'feature', currentBranch: 'main', newCount: 1, notObservedCount: 1 });
    expect(renderMarkdown(crossBranch)).toContain('Cross-branch comparison');
    for (const invalid of [newest, pending, lab, other, randomUUID()]) expect(() => service.build(newest, invalid)).toThrow('earlier finished static scan');
    expect(() => service.build(first, newest)).toThrow('earlier finished static scan');
    // Identical timestamps still use insertion order.
    expect(service.build(branch, second).comparison?.previousScanId).toBe(second);
    expect(() => service.build(second, branch)).toThrow('earlier finished static scan');
  });
  it('retains a uniquely matching npm advisory after a package upgrade while distinguishing new and absent findings', () => {
    const before = scan('2026-01-01', 'completed', null, ['npm-audit']);
    const after = scan('2026-01-02', 'completed', null, ['npm-audit']);
    const old = run(before, 'npm-audit', '10.9.8');
    const current = run(after, 'npm-audit', '10.9.8');
    const dependency = (runId: string, fingerprint: string, ruleId: string, version: string, relativePath = 'node_modules/fixture-package') => {
      const id = finding(runId, fingerprint);
      database.db.update(findings).set({ ruleId, packageName: 'fixture-package', packageVersion: version, relativePath }).where(eq(findings.id, id)).run();
      return id;
    };
    const previousId = dependency(old, 'before-upgrade', 'npm:1234', '1.2.3');
    const currentId = dependency(current, 'after-upgrade', 'npm:1234', '1.2.4');
    dependency(old, 'removed', 'npm:1235', '1.2.3');
    dependency(current, 'new-advisory', 'npm:1236', '1.2.4');
    dependency(old, 'old-location', 'npm:1237', '1.2.3', 'node_modules/old/node_modules/fixture-package');
    dependency(current, 'new-location', 'npm:1237', '1.2.4', 'node_modules/new/node_modules/fixture-package');
    dependency(old, 'ambiguous1', 'npm:1238', '1.2.3');
    dependency(old, 'ambiguous2', 'npm:1238', '1.2.2');
    dependency(current, 'ambiguous-current', 'npm:1238', '1.2.4');
    const report = service.build(after);
    expect(report.comparison).toMatchObject({ newCount: 3, notObservedCount: 4, unchangedCount: 1 });
    expect(report.comparison?.unchangedFindings).toEqual([expect.objectContaining({ findingId: currentId, previousFindingId: previousId, previousPackageVersion: '1.2.3', packageVersion: '1.2.4', matchType: 'dependency' })]);
    expect(report.comparison?.notObservedFindings.map(item => item.fingerprint)).toEqual(expect.arrayContaining(['removed', 'old-location', 'ambiguous1', 'ambiguous2']));
    expect(renderMarkdown(report)).toContain('Version changed from');
  });
  it('excludes changed versions and different branches', () => {
    const before = scan('2026-01-01');
    finding(run(before, 'npm-audit', '10.9.8'), 'old');
    const unrelated = scan('2026-01-02', 'completed', 'feature');
    finding(run(unrelated, 'npm-audit', '10.9.8'), 'unrelated');
    const after = scan('2026-01-03');
    finding(run(after, 'npm-audit', '11.0.0'), 'new');
    const report = service.build(after);
    expect(report.comparison).toMatchObject({ previousScanId: before, comparableScanners: [], newCount: 0, notObservedCount: 0 });
  });
  it('excludes changed IaC adapter scopes and incomplete checks from comparison', () => {
    const before = scan('2026-01-01', 'completed', null, ['trivy-config']);
    const old = run(before, 'trivy-config', '0.77.0');
    finding(old, 'older-scope');
    const after = scan('2026-01-02', 'completed', null, ['trivy-config']);
    const current = run(after, 'trivy-config', '0.77.0');
    database.db.update(scannerRuns).set({ summary: { adapterRevision: 2, checked: 4, exceptions: 1 } }).where(eq(scannerRuns.id, current)).run();
    finding(current, 'retained-finding');
    const report = service.build(after);
    expect(report.complete).toBe(false);
    expect(report.counts.total).toBe(1);
    expect(report.comparison).toMatchObject({ comparableScanners: [], excludedScanners: ['trivy-config'], notObservedCount: 0 });
    database.db.update(scannerRuns).set({ summary: { adapterRevision: 2, checked: 4, exceptions: 0 } }).where(eq(scannerRuns.id, current)).run();
    expect(service.build(after).complete).toBe(true);
    expect(service.build(after).comparison?.comparableScanners).toEqual([]);
    database.db.update(scannerRuns).set({ summary: { adapterRevision: 2, checked: 4, exceptions: 0 } }).where(eq(scannerRuns.id, old)).run();
    expect(service.build(after).comparison?.newFindings[0]).toMatchObject({ scannerId: 'trivy-config', fingerprint: 'retained-finding', findingId: expect.any(String) });
  });
  it('exports safe JSON and Markdown without raw evidence, local path or stored credentials', () => {
    const id = scan('2026-01-01');
    const actual = run(id, 'npm-audit', '10.9.8');
    run(id, 'semgrep', '1.190.0');
    database.db.update(scannerRuns).set({ summary: { total: 17 } }).where(eq(scannerRuns.id, actual)).run();
    finding(actual, 'fingerprint', '<script>alert(1)</script> | ![img](https://bad.invalid)');
    const report = service.build(id);
    const json = JSON.stringify(report);
    const markdown = renderMarkdown(report);
    expect(report.complete).toBe(true);
    expect(report.findings[0]?.evidence).toBe('[REDACTED]');
    expect(report.scannerRuns.find(item => item.id === actual)).toMatchObject({ findingCount: 1, summary: { total: 17 } });
    for (const output of [json, markdown]) {
      expect(output).not.toContain('SYNTHETIC_RAW_SECRET');
      expect(output).not.toContain('synthetic-server-key');
      expect(output).not.toContain('/private/');
    }
    expect(markdown).not.toContain('<script>');
    expect(markdown).not.toContain('![img]');
    expect(markdown).toContain('## Findings');
    expect(markdown).toContain('## Limitations');
  });
  it('rejects unfinished reports and enforces local authentication on exports', async () => {
    const id = scan('2026-01-01');
    const active = scan('2026-01-02', 'running');
    expect(() => service.build(active)).toThrow('after the scan finishes');
    const server = createApp(config, database, pino({ enabled: false })).listen(0, '127.0.0.1');
    try {
      await new Promise<void>((resolve, reject) => { server.once('listening', resolve); server.once('error', reject); });
      const address = server.address();
      if (!address || typeof address === 'string') throw new Error('Missing address');
      const call = (path: string, headers: Record<string, string> = {}, payload?:unknown) => new Promise<{ status: number; text: string; headers: Record<string, unknown> }>((resolve, reject) => {
        const req = request({ hostname: '127.0.0.1', port: address.port, path, method:payload?'POST':'GET',headers: { ...(payload?{'Content-Type':'application/json'}:{}),Host: '127.0.0.1:4317', ...headers } }, res => {
          let text = ''; res.setEncoding('utf8'); res.on('data', chunk => { text += chunk; }); res.on('end', () => resolve({ status: res.statusCode ?? 500, text, headers: res.headers }));
        });
        req.on('error', reject); req.end(payload?JSON.stringify(payload):undefined);
      });
      const url = `/api/scans/${id}/report/export?format=json`;
      expect((await call(url)).status).toBe(401);
      expect((await call(`/api/scans/${id}/report`)).status).toBe(401);
      expect((await call(`/api/scans/${id}/report/comparison-options`)).status).toBe(401);
      const session = await call('/api/session', { 'X-AppSec-Client': '1' });
      const headers = { Authorization: `Bearer ${JSON.parse(session.text).data.token}` };
      const trendUrl = `/api/projects/${project}/trend`;
      expect((await call(trendUrl)).status).toBe(401);
      const trendResponse = await call(trendUrl, headers);
      expect(trendResponse.status).toBe(200);
      expect(projectTrendSchema.parse(JSON.parse(trendResponse.text).data).projectId).toBe(project);
      expect((await call('/api/projects/invalid/trend', headers)).status).toBe(400);
      expect((await call(`/api/projects/${randomUUID()}/trend`, headers)).status).toBe(404);
      const earlier = scan('2025-12-01');
      const preview='/api/scans/'+id+'/report/pdf';
      const params={options:defaults,baselineId:earlier};
      expect((await call(preview,{},params)).status).toBe(403);
      expect((await call(preview,{Origin:'http://127.0.0.1:5173'},params)).status).toBe(401);
      const trusted={...headers,Origin:'http://127.0.0.1:'+config.port};
      expect((await call(preview,trusted,{...params,arbitrary:true})).status).toBe(400);
      expect((await call(preview,trusted,{...params,baselineId:id})).status).toBe(409);
      const summaryPath=preview+'-summary';
      expect((await call(summaryPath,{}, {...params,approved:true})).status).toBe(403);
      expect((await call(summaryPath,trusted,params)).status).toBe(400);
      expect((await call(summaryPath,trusted,{...params,approved:true,provider:'openai'})).status).toBe(400);
      expect((await call(summaryPath,trusted,{...params,approved:true,text:'arbitrary prompt'})).status).toBe(400);
      expect((await call(summaryPath,trusted,{...params,approved:true})).status).toBe(409);
      const response=await call(preview,trusted,params);
      expect(response.status).toBe(200);
      expect(pdfContentSchema.parse(JSON.parse(response.text).data).privacy).toBe('anonymous');
      const json = await call(url, headers);
      expect(json.status).toBe(200);
      expect(json.headers['content-disposition']).toContain(`appsec-scan-${id}.json`);
      expect(JSON.parse(json.text)).toMatchObject({ scanId: id, schemaVersion: 1 });
      const summary = await call(`/api/scans/${id}/report`, headers);
      expect(summary.status).toBe(200);
      const payload = JSON.parse(summary.text).data;
      expect(reportSummarySchema.safeParse(payload).success).toBe(true);
      expect(payload).not.toHaveProperty('findings');
      const markdown = await call(`/api/scans/${id}/report/export?format=markdown`, headers);
      expect(markdown.headers['content-type']).toContain('text/markdown');
      expect(markdown.text).toContain('# AppSec scan report');

      const selectedUrl = `/api/scans/${id}/report?baseline=${earlier}`;
      expect((await call(selectedUrl)).status).toBe(401);
      expect(JSON.parse((await call(selectedUrl, headers)).text).data.comparison.previousScanId).toBe(earlier);
      const explicitExport = await call(`${url}&baseline=${earlier}`, headers);
      expect(JSON.parse(explicitExport.text).comparison.previousScanId).toBe(earlier);
      expect(explicitExport.headers['content-disposition']).toContain(`-vs-${earlier}`);
      expect(comparisonScanOptionsSchema.parse(JSON.parse((await call(`/api/scans/${id}/report/comparison-options`, headers)).text).data).map(item => item.id)).toEqual([id, earlier]);
      expect((await call(`/api/scans/${id}/report?baseline=invalid`, headers)).status).toBe(400);
      expect((await call(`/api/scans/${id}/report?baseline=${id}`, headers)).status).toBe(409);

      expect((await call(`/api/scans/${active}/report`, headers)).status).toBe(409);
      expect((await call(`/api/scans/${id}/report/export?format=html`, headers)).status).toBe(400);
    } finally { if (server.listening) await new Promise<void>(resolve => server.close(() => resolve())); }
  });
});
