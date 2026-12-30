import {useState} from "react";
import type {VulnerabilityInventory} from "@appsec/shared";
import type {Page,RouteParams} from "../../app/navigation";
import type {Project} from "../../lib/audit";
import {Panel,field,primary,secondary,formatDate} from "../../components/ui";
import {buildFixPlan} from "./buildFixPlan";

type Props={
 initialProject?:string;
 inventory:VulnerabilityInventory;
 projects:Project[];
 navigate:(page:Page,params?:RouteParams)=>void;
 onOpen:(scanId:string,findingId:string)=>void;
 inspect:(id:string)=>void;
};

export function FixPlan({initialProject,inventory,projects,navigate,onOpen,inspect}:Props){
 const [project,setProject]=useState(initialProject??"");
 const [baseline,setBaseline]=useState("");
 const [limit,setLimit]=useState(25);
 const names=new Map(projects.map(p=>[p.id,p.name]));
 const scans=inventory.fixSnapshots.filter(s=>!project||s.projectId===project);
 const groups=buildFixPlan(inventory,baseline,project);
 const counts=groups.reduce((totals,g)=>({
   observed:totals.observed+g.observed,absent:totals.absent+g.absent,uncertain:totals.uncertain+g.uncertain
 }),{observed:0,absent:0,uncertain:0});
 const waiting=inventory.coverage.filter(c=>c.scannerId==="npm-audit" && (!project||c.projectId===project) && c.status!=="completed");
 return <Panel title="Fix plan" description="npm audit · Potential shared updates by asset, branch and scan. Review changes manually before retesting.">
  <div className="grid gap-3 md:grid-cols-2">
    <label className="min-w-0 text-xs">Asset
      <select className={field} value={project} onChange={event=>{setProject(event.target.value);setBaseline("");setLimit(25);}}>
        <option value="">All assets</option>
        {projects.map(p=><option key={p.id} value={p.id}>{p.name}</option>)}
      </select>
    </label>
    <label className="min-w-0 text-xs">Plan baseline
      <select className={field} value={baseline} onChange={event=>{setBaseline(event.target.value);setLimit(25);}}>
        <option value="">Latest run per branch · active findings</option>
        {scans.map(s=><option key={s.scanId} value={s.scanId}>{names.get(s.projectId)} · {s.branch??"local"} · {formatDate(s.createdAt)} · {s.entries.length} findings</option>)}
      </select>
    </label>
  </div>
  <div className="my-4 grid grid-cols-2 gap-3 sm:grid-cols-4">
    {Object.entries({"Repair groups":groups.length,"Still reported":counts.observed,"Not observed":counts.absent,"Inconclusive":counts.uncertain}).map(([label,n])=>
      <div key={label} className="rounded-lg border border-slate-700 p-3"><strong className="block text-xl">{n}</strong><span className="text-xs text-slate-400">{label}</span></div>)}
  </div>
  {baseline ? <p className="text-xs text-slate-300">Baseline findings compared with the latest npm run on the same branch. Absence does not confirm resolution. Workflow and review decisions reflect current state.</p> :
    <p className="text-xs text-slate-400">Choose an earlier baseline to see retest outcomes. Accepted risks, false positives and resolved items are excluded from the active queue.</p>}
  {waiting.length>0 && <p className="my-2 text-sm text-amber-300">{waiting.length} incomplete npm runs. Select a previous baseline to review coverage.</p>}
  <p className="my-3 text-xs text-slate-400">Order follows the highest effective priority in each group. Manual priority replaces the suggestion for that finding. Ties use severity, asset criticality, fix availability and group size.</p>
  {!groups.length && <p className="py-4">No matching npm groups. Select a scan with findings or run npm audit.</p>}
  <div className="space-y-3">
    {groups.slice(0,limit).map(g=>{
      const s=g.snapshot;
      const compared=s.latestScanId!==s.scanId;
      return <article key={g.key} className="rounded-xl border border-slate-700 bg-slate-950/30 p-4 text-sm">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 break-all">
            <p className="text-xs text-slate-400">{names.get(s.projectId)} · {s.branch??"local"} · {formatDate(s.createdAt)}</p>
            <h4 className="my-1 text-base font-semibold">{g.name} {g.fix?.version && "→ "+g.fix.version}</h4>
            <p className="text-xs text-teal-300">{g.fix?.direct?"Direct dependency":"Affected package · verify dependency chain"} · {g.fix?.available==null?"Fix availability unknown":g.fix.available?"Fix reported by npm":"No fix reported"}</p>
            {g.major && <p className="text-xs text-amber-300">Major update · check compatibility</p>}
          </div>
          <div className="flex flex-wrap gap-2">
            {compared && <button className={secondary} onClick={()=>navigate("scans",{scanId:s.latestScanId,baselineScanId:s.scanId})}>Compare scans</button>}
            <button className={primary} onClick={()=>navigate("newScan",{scanId:s.scanId,baselineScanId:s.scanId})}>Prepare retest</button>
          </div>
        </div>
        <p className="my-2 text-xs"><strong className="uppercase">{g.priority}</strong> · {g.manual} manual priorities · {g.severity} peak severity · {g.rows[0]?.item.assetCriticality} asset criticality · {g.rows.length} findings</p>
        {compared && <p className="mb-2 text-xs text-slate-300">{g.observed} still reported · {g.absent} not observed · {g.uncertain} inconclusive</p>}
        <details>
          <summary className="cursor-pointer text-teal-300">Review findings</summary>
          <div className="max-h-80 overflow-y-auto">{g.rows.map(r=>
            <div key={r.findingId} className="flex flex-wrap justify-between gap-2 border-t border-slate-700 py-2">
              <button className="break-all text-left text-xs underline" onClick={()=>onOpen(s.scanId,r.findingId)}>{r.name}@{r.version} · {r.rule} · {r.severity}</button>
              <span className="text-xs">{r.observation.replaceAll("_"," ")} · {r.item.workflow.priority==="unset"?"Suggested "+r.item.suggestedPriority:"Manual "+r.item.workflow.priority}</span>
              <button className={secondary} onClick={()=>inspect(r.id)}>Workflow</button>
            </div>)}</div>
        </details>
      </article>;
    })}
  </div>
  {groups.length>limit && <button className={secondary} onClick={()=>setLimit(limit+25)}>Show more groups</button>}
 </Panel>;
}
