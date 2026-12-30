import { eq, sql } from 'drizzle-orm';
import {
  buildFixPlan, gateSeverities, scannerIdSchema,
  type PdfContent, type PdfOptions, type PdfSection,
} from '@appsec/shared';
import type { AppDatabase } from '../../db/client.js';
import { scans, vulnerabilityWorkflowEvents } from '../../db/schema/index.js';
import { vulnerabilityIdentity, vulnerabilityScope, type VulnerabilityService } from '../vulnerabilities/service.js';
import type { ReportService, ScanReport } from './service.js';

type ReportRow = PdfSection['rows'][number];
type Finding = ScanReport['findings'][number];

const guidance:Record<string,string> = {
  'npm-audit':'Review the affected dependency in Fix plan. Check compatibility and retest after updating.',
  'osv-scanner':'Check the advisory against the locked version. Review an upstream update and rerun the audit.',
  semgrep:'Review the flagged code in context. Add a regression test for the expected behavior.',
  gitleaks:'Confirm ownership, revoke any exposed credential and review rotation with its owner.',
  'trivy-config':'Review the reported configuration against least privilege and verify the change in staging.',
  'expo-doctor':'Check compatibility with the project SDK and rerun the diagnostics.',
};
const scanner = (value:string) => scannerIdSchema.safeParse(value).success ? value : 'Other scanner';
const safe = (value:string) => value.replace(/[\p{Cc}\p{Cf}]/gu,' ').replace(/\s+/gu,' ').trim();
const severity = (value:string) => gateSeverities.find(level=>level===value) ?? 'unknown';
const review = (value:string) => value==='confirmed'?'Confirmed':value==='false_positive'?'False positive':'Unreviewed';
const status = (value:string) => ['completed','failed','skipped','cancelled'].includes(value)?value:'unavailable';

function verifiedClosures(database:AppDatabase,report:ScanReport){
  const comparison=report.comparison;
  if (!comparison?.sameBranch || !comparison.notObservedCount) return 0;
  const previous=database.db.select().from(scans).where(eq(scans.id,comparison.previousScanId)).get();
  if (!previous) return 0;
  const absent=new Set(comparison.notObservedFindings.map(row=>
    vulnerabilityIdentity(vulnerabilityScope(previous,row.scannerId),row.fingerprint)));
  const events=database.db.select({id:vulnerabilityWorkflowEvents.vulnerabilityId,verification:vulnerabilityWorkflowEvents.verification})
    .from(vulnerabilityWorkflowEvents)
    .where(sql`json_extract(${vulnerabilityWorkflowEvents.verification}, '$.retestId') = ${report.scanId}`).all();
  return new Set(events.filter(event=>event.verification?.baselineId===previous.id && absent.has(event.id)).map(event=>event.id)).size;
}

function changes(report:ScanReport, anonymous:boolean, technical:boolean, verified:number):PdfSection {
  const diff=report.comparison;
  const heading='Change since baseline';
  if(!diff) return {heading,rows:[{title:'No baseline available',lines:[
    'This scan has no saved comparison. No trend or retest outcome can be inferred.',
  ]}]};
  const comparable=diff.comparableScanners.length;
  const rows:ReportRow[]=[];
  const excluded=diff.excludedScanners.length;
  const scope=diff.sameBranch?'Same branch':'Different branches · read only';
  const date=anonymous?'':' · '+safe(diff.previousCreatedAt);
  const title=`${scope} · ${comparable} of ${diff.coverage.length} scanners comparable${date}`;
  if(!comparable) rows.push({title,lines:['No comparable results. The change in finding count is unknown.']});
  else {
    const returned=new Set(diff.returningIds);
    const added=diff.newFindings.filter(row=>!returned.has(row.findingId)).length;
    const retained=diff.unchangedFindings.filter(row=>!returned.has(row.findingId)).length;
    const before=diff.unchangedCount+diff.notObservedCount;
    const after=diff.unchangedCount+diff.newCount;
    const lines=[
      `Comparable findings: ${before} → ${after}   /   New ${added}   /   Persistent ${retained}   /   Returned ${returned.size}`,
      `Not observed again: ${diff.notObservedCount}   /   Inconclusive baseline findings: ${diff.inconclusiveFindings.length}`,
      diff.sameBranch ? `Human closures recorded against this comparison: ${verified}` : 'Cross-branch changes cannot verify a repair.',
    ];
    rows.push({title,lines});
  }
  if(technical){
    for(const entry of diff.coverage){
      const versions=anonymous?'':` · ${entry.before??'—'} → ${entry.after??'—'}`;
      rows.push({title:scanner(entry.scannerId)+versions,lines:[
        entry.reason ? (anonymous?'Excluded from comparison':safe(entry.reason)) : 'Comparable',
      ]});
    }
    const previousRows = [
      ...diff.notObservedFindings.map(item=>({item,state:'Not observed again'})),
      ...diff.inconclusiveFindings.map(item=>({item,state:'Inconclusive'})),
    ];
    for(const {item,state} of previousRows){
      rows.push({title:state+' · '+scanner(item.scannerId)+' · '+severity(item.severity),
        lines:[anonymous?'Historical finding · details withheld':safe(item.title)]});
    }
  }else if(excluded){
    rows[0]!.lines.push(`${excluded} checks excluded. The comparison covers only matching runs.`);
  }
  return {heading,rows};
}

function findingRows(report:ScanReport,options:PdfOptions):ReportRow[]{
  const anonymous=options.privacy==='anonymous';
  const diff=options.comparison && report.comparison;
  const states=new Map<string,string>();
  if(diff){
    for(const item of diff.newFindings)states.set(item.findingId,'New');
    for(const item of diff.unchangedFindings)states.set(item.findingId,'Persistent');
    for(const id of diff.returningIds)states.set(id,'Returned');
  }
  const rank=(item:Finding)=>gateSeverities.indexOf(severity(item.severity));
  return [...report.findings].sort((a,b)=>rank(a)-rank(b)).map((item,index)=>{
    const tool=scanner(item.scannerId);
    const label=anonymous ? 'Finding '+String(index+1).padStart(3,'0') : safe(item.title);
    const lines=[tool+' · '+review(item.reviewStatus)+(diff?' · '+(states.get(item.id)??'Not comparable'):'')];
    if(!anonymous){
      const location=options.locations && item.relativePath ?
        safe(item.relativePath)+(item.line ? ':'+item.line:'') : '';
      const pkg=item.packageName ? safe(item.packageName)+'@'+safe(item.packageVersion??'unknown') : '';
      lines.push([safe(item.ruleId),pkg,location].filter(Boolean).join(' · '));
      const ids=item.identifiers.filter(value=>/^(?:CVE-\d{4}-\d{4,}|CWE-\d+|GHSA-[a-z0-9-]{14})$/.test(value));
      if(ids.length) lines.push(ids.join(', '));
    }
    if(item.reviewStatus!=='false_positive') lines.push('Next step: '+(guidance[tool] ??
      'Review the observation with the owner and repeat the same checks after remediation.'));
    return {title:severity(item.severity).toUpperCase()+'   /   '+label,lines};
  });
}

export function preparePdf(database:AppDatabase,reports:ReportService,vulnerabilities:VulnerabilityService,
  scanId:string,options:PdfOptions,baselineId?:string,report=reports.build(scanId,baselineId)):PdfContent{
  const anonymous=options.privacy==='anonymous';
  const technical=options.kind==='technical';
  const {counts,securityGate}=report;
  const gate=securityGate.primaryEvaluation;
  const selectedIds=database.db.select({ids:scans.selectedScanners}).from(scans).where(eq(scans.id,scanId)).get()!.ids;
  const sections:PdfSection[]=[];
  const completed=report.scannerRuns.filter(run=>run.status==='completed' && !run.summary?.exceptions).length;
  const coverage=`${report.complete?'Complete':'Incomplete'} · ${completed} / ${selectedIds.length} checks complete`;
  if(options.comparison) sections.push(changes(report,anonymous,technical,verifiedClosures(database,report)));

  const gateLabel=securityGate.state.replaceAll('_',' ');
  const primary=gate ? ' · policy v'+gate.policy.version+
    (securityGate.activePolicy?.id!==gate.policy.id?' · historical':'') : '';
  const failures=report.scannerRuns.filter(run=>run.status!=='completed' || run.summary?.exceptions);
  const reviewLine=`Confirmed ${counts.review.confirmed}   /   Unreviewed ${counts.review.unreviewed}   /   False positives ${counts.review.false_positive}`;
  const actionRows:ReportRow[]=[];
  const projectId=securityGate.projectId;
  const npmRun=report.scannerRuns.find(run=>run.scannerId==='npm-audit');
  if(options.priorities && npmRun?.status==='completed'){
    const inventory=vulnerabilities.inventory(true,projectId);
    const plan=buildFixPlan(inventory,scanId,projectId,true);
    for (const [index,group] of plan.slice(0,3).entries()){
      const target=anonymous?'Dependency group '+(index+1):safe(reports.text(group.name));
      const version=!anonymous && group.fix?.version?' → '+safe(reports.text(group.fix.version)):'';
      const action=group.fix?.available===true?'Review upgrade':group.fix?.available===false?'Review alternatives':'Check fix availability';
      actionRows.push({title:`${(group.priority??'unset').toUpperCase()}  /  ${target}${version}`,
        lines:[`${action} · ${group.observed} observed findings${group.major?' · Review breaking changes':''}`]});
    }
  }
  if(options.priorities) sections.push({heading:'Fix plan · current priorities for this scan',rows:actionRows.length?actionRows:[
    {title:!npmRun?'npm audit was not selected':npmRun.status!=='completed'?'npm audit did not finish':'No open npm groups in this scan',lines:['Check scanner coverage and review remaining non-dependency findings separately.']},
  ]});
  if(!technical){
    const labels=[...failures.map(run=>scanner(run.scannerId)),
      ...selectedIds.filter(id=>!report.scannerRuns.some(run=>run.scannerId===id)).map(scanner)];
    sections.push({heading:'Coverage and severity',rows:[{
      title:report.complete?'All selected checks completed':labels.length?'Incomplete: '+labels.join(', '):'Scan incomplete · check source and selected tools',
      lines:[`Medium ${counts.severity.medium}   /   Low ${counts.severity.low}   /   Info ${counts.severity.info}   /   Unknown ${counts.severity.unknown}`],
    }]});
  }
  if(technical){
    const labels=new Set(report.scannerRuns.map(run=>run.scannerId));
    const missing=selectedIds.filter(id=>!labels.has(id)).map(id=>({
      title:scanner(id)+' · missing run',lines:['No usable result was recorded.'],
    }));
    sections.push({heading:'Scanner coverage',rows:[...missing,...report.scannerRuns.map(run=>{
      const label=scanner(run.scannerId);
      const full=run.status==='completed' && !run.summary?.exceptions;
      const name=anonymous?label:label+' · '+safe(run.version??'Version unknown');
      return {title:name+' · '+status(run.status),lines:[
        (run.findingCount===null?'No usable count':run.findingCount+' findings')+
          (full?'':' · Incomplete checks')+(run.summary?.exceptions?' · Exceptions: '+run.summary.exceptions:''),
      ]};
    })]});
    if(gate)sections.push({heading:'Security gate · recorded checks',rows:gate.result.checks.map(check=>({
      title:check.outcome+' · '+(anonymous?check.code.replaceAll('_',' '):safe(check.label)),
      lines:[anonymous ? (check.actual===null?'Check recorded':'Actual: '+check.actual) : safe(check.detail)],
    }))});
    sections.push({heading:'Findings · highest severity first',rows:findingRows(report,options)});
  }
  sections.push({heading:'Scope and interpretation',rows:[
    {title:reviewLine,lines:[
      report.complete?'Selected checks completed. Scanner coverage is limited.':'Incomplete scan. Missing results do not indicate a clean project.',
      'A missing finding is not proof of repair. Different scanners can report the same issue.',
      ...(technical?['Recommendations are review steps. Raw evidence, finding assessments and human notes are excluded.']:[]),
    ]},
  ]});
  const metrics=[
    {label:'Findings',value:counts.total},{label:'Critical',value:counts.severity.critical},
    {label:'High',value:counts.severity.high},{label:'To review',value:counts.review.unreviewed},
  ];
  return {
    privacy:options.privacy,kind:options.kind,metrics,sections,coverage,gate:gateLabel+primary,
    subject:anonymous?'Anonymous asset':safe(report.projectName),
    context:anonymous?'Aggregated security review':safe(report.createdAt)+' · '+report.scanId.slice(0,8)+
      (report.branch?' · '+safe(report.branch):'')+(report.revision?' · '+safe(report.revision).slice(0,12):''),
  };
}
