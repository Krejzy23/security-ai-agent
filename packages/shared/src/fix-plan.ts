import type { FixSnapshot, Vulnerability, VulnerabilityInventory } from './vulnerability.js';

type Entry = FixSnapshot['entries'][number];
export type PlanRow = Entry & { item: Vulnerability };
const priority = ['unset','low','normal','high','urgent'];
const severity = ['unknown','info','low','medium','high','critical'];
const impact = ['low','normal','high','critical'];
const highest = (rows:PlanRow[], rank:(row:PlanRow)=>number) =>
  rows.reduce((best,row)=>Math.max(best,rank(row)),0);

export function buildFixPlan(inventory:VulnerabilityInventory, baseline:string, project:string, openObservedOnly=false) {
  const items = new Map(inventory.findings.map(item=>[item.id,item]));
  const groups = new Map<string,{snapshot:FixSnapshot; rows:PlanRow[]}>();
  for (const snapshot of inventory.fixSnapshots) {
    if (project && snapshot.projectId!==project) continue;
    if (baseline ? baseline!==snapshot.scanId : snapshot.scanId!==snapshot.latestScanId) continue;
    for (const entry of snapshot.entries) {
      const item=items.get(entry.id);
      if (!item || item.reviewStatus==='false_positive' || item.workflow.status==='accepted_risk') continue;
      if ((!baseline || openObservedOnly) && item.workflow.status==='resolved') continue;
      if (openObservedOnly && entry.observation!=='observed') continue;
      // A hoisted node_modules path alone does not establish a direct dependency.
      const key=JSON.stringify([snapshot.scanId,entry.fix?.direct??entry.name,
        !!entry.fix?.direct,entry.fix?.version,entry.fix?.available]);
      const group=groups.get(key)??{snapshot,rows:[]};
      group.rows.push({...entry,item});
      groups.set(key,group);
    }
  }
  return [...groups.entries()].map(([key,{snapshot,rows}])=>{
    const rank=(row:PlanRow)=>priority.indexOf(row.item.workflow.priority==='unset'?
      row.item.suggestedPriority:row.item.workflow.priority);
    rows.sort((a,b)=>rank(b)-rank(a)||severity.indexOf(b.severity)-severity.indexOf(a.severity));
    const first=rows[0]!;
    const level=highest(rows,rank);
    const risk=highest(rows,row=>severity.indexOf(row.severity));
    const criticality=impact.indexOf(first.item.assetCriticality);
    const manual=rows.filter(row=>row.item.workflow.priority!=='unset').length;
    const available=first.fix?.available;
    const readiness=available===true ? (first.fix?.version ? 3 : 2) : available===false ? 0 : 1;
    return {key,snapshot,rows,fix:first.fix,name:first.fix?.direct??first.name,
      major:rows.some(row=>row.fix?.major),manual,level,priority:priority[level],
      severity:severity[risk],risk,criticality,readiness,
      observed:rows.filter(row=>row.observation==='observed').length,
      absent:rows.filter(row=>row.observation==='not_observed').length,
      uncertain:rows.filter(row=>row.observation==='inconclusive').length};
  }).sort((a,b)=>b.level-a.level || b.risk-a.risk || b.criticality-a.criticality ||
    b.readiness-a.readiness || b.rows.length-a.rows.length || a.key.localeCompare(b.key));
}
