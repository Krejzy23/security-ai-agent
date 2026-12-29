import {useState} from "react";
import type {Evaluation} from "@appsec/shared";
import {aiApi} from "../../lib/audit";
import {routeHref} from "../../app/navigation";

export function EvaluationDashboard({evaluation:e}:{evaluation:Evaluation}){
  const [busy,setBusy]=useState(false);
  const [error,setError]=useState("");
  const [filter,setFilter]=useState("");
  const [prepared,setPrepared]=useState<string[]>([]);
  const cases=e.cases.filter(row=>row.title.toLowerCase().includes(filter.toLowerCase()))
    .sort((a,b)=>Number(b.eligible)-Number(a.eligible));
  async function prepare(id:string){
    setBusy(true);
    setError("");
    try{
      await aiApi.pair(id);
      setPrepared(old=>[...old,id]);
    }catch(err){
      setError(err instanceof Error?err.message:"Could not create drafts");
    }finally{setBusy(false);}
  }
  return <section className="space-y-4 pb-5 text-sm">
    <h3 className="text-lg font-semibold">AI evaluation</h3>
    <div className="grid gap-3 md:grid-cols-3">
      {(["explanation","remediation"] as const).map(key=>{
        const scores=e[key];
        const total=scores.helpful+scores.partial+scores.incorrect;
        return <div key={key} className="rounded-lg border border-slate-700 p-3">
          <h4 className="capitalize">{key} · {total} reviews</h4>
          <div className="my-3 flex h-2 overflow-hidden rounded bg-slate-800" aria-hidden>
            {[scores.helpful,scores.partial,scores.incorrect].map((n,i)=><span key={i} style={{width:total?n/total*100+"%":0}} className={["bg-teal-400","bg-amber-400","bg-rose-400"][i]}/>)}
          </div>
          <p className="text-xs text-slate-300">{scores.helpful} helpful · {scores.partial} partial · {scores.incorrect} incorrect</p>
        </div>;
      })}
      <div className="rounded-lg border border-slate-700 p-3">
        <h4>Applied suggestions · {e.applied}</h4>
        <p className="mt-2 text-xs">{e.observed} observed again · {e.not_observed} not observed · {e.inconclusive} inconclusive · {e.applied-e.observed-e.not_observed-e.inconclusive} unlinked</p>
        <p className="text-xs text-slate-400">Retests cannot establish causation.</p>
      </div>
    </div>
    <h4 className="font-semibold">Paired comparison · local Ollama</h4>
    <p className="text-xs text-slate-400">Same finding and model, with and without matching approved memory from before the scan. Human labels stay outside both prompts. Only the latest complete pair per finding and model counts. Small samples can be misleading.</p>
    {e.comparisons.map(group=><article key={group.model} className="space-y-2 rounded-lg border border-slate-700 p-3">
      <strong>{group.model} · {group.memory.labeled} pairs</strong>
      {(["baseline","memory"] as const).map(side=>{
        const metrics=group[side];
        return <div key={side}>
          <div className="flex justify-between"><span>{side==="baseline"?"Without memory":"With memory"}</span><span>{((metrics.accuracy??0)*100).toFixed(1)}% correct</span></div>
          <div className="my-1 h-2 rounded bg-slate-800"><div className="h-full rounded bg-teal-400" style={{width:(metrics.accuracy??0)*100+"%"}}/></div>
          <p className="text-xs text-slate-400">{metrics.underestimated} high / urgent underestimated · {metrics.abstained} abstentions</p>
        </div>;
      })}
      <p>{group.improved} gained correct · {group.degraded} lost correct · {group.tied} unchanged accuracy</p>
    </article>)}
    <details>
      <summary className="cursor-pointer text-teal-300">Review cases · {e.cases.filter(c=>c.eligible).length} eligible of {e.cases.length} labeled findings</summary>
      <p className="py-2 text-xs">Confirm or correct a priority in Vulnerabilities. A matching earlier scan on the same branch needs approved memory. Preparing creates two drafts. Approve each separately in AI assistant. Both use your token budget.</p>
      <input className="w-full rounded bg-slate-900 p-2" aria-label="Filter cases" placeholder="Filter findings" value={filter} onChange={event=>setFilter(event.target.value)}/>
      {error && <p role="alert">{error}</p>}
      <div className="max-h-96 overflow-auto">
        {cases.map(row=><div key={row.labelId} className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-700 py-3">
          <div><p>{row.title} · {row.expected}</p>
            <p className="text-xs text-slate-400">{row.scanId.slice(0,8)} · {row.eligible?"Historical memory available":"No approved history before scan"}</p>
            {row.results.map(r=><p key={r.model}>{r.model} · baseline {r.baseline} → memory {r.memory}</p>)}
          </div>
          {row.eligible && !row.pending && !prepared.includes(row.labelId) && <button className="rounded bg-teal-300 px-3 py-2 text-slate-950 disabled:opacity-50" disabled={busy} onClick={()=>void prepare(row.labelId)}>Prepare local A/B</button>}
          <a className="text-teal-300" href={routeHref("ai",{scanId:row.scanId,findingId:row.findingId})}>{row.pending || prepared.includes(row.labelId)?"Review drafts":"AI assistant"} →</a>
        </div>)}
      </div>
    </details>
  </section>;
}
