import {useEffect,useState} from "react";
import type {AiAction} from "@appsec/shared";
import {aiApi} from "../../lib/audit";
import {routeHref} from "../../app/navigation";
import {AiFeedbackForm} from "./AiFeedbackForm";

export function FindingFeedback({scanId,findingId}:{scanId:string;findingId:string}){
 const [actions,setActions]=useState<AiAction[]>([]);
 const [error,setError]=useState(false);
 const [selected,setSelected]=useState("");
 useEffect(()=>{
  let active=true;
  void aiApi.actions(scanId).then(rows=>{
    if(active) setActions(rows.filter(a=>a.findingId===findingId && !a.experiment && a.status==="completed" && a.result));
  }).catch(()=>{if(active)setError(true);});
  return ()=>{active=false;};
 },[scanId,findingId]);
 const action=actions.find(a=>a.id===selected)??actions[0];
 return <details className="rounded-lg border border-slate-700 p-3 text-sm">
  <summary className="cursor-pointer font-semibold">AI feedback · {actions.length} assessments</summary>
  <a className="text-teal-300" href={routeHref("ai",{scanId,findingId})}>Open AI assistant →</a>
  {error && <p role="alert">Could not load assessments.</p>}
  {action?.result && <div className="space-y-2 pt-2">
    <select aria-label="Assessment" className="w-full bg-slate-900 p-2" value={action.id} onChange={e=>setSelected(e.target.value)}>
      {actions.map(a=><option key={a.id} value={a.id}>{a.model} · {new Date(a.createdAt).toLocaleString()}</option>)}
    </select>
    <p>{action.result.explanation}</p><p>{action.result.remediation}</p>
    <p className="text-xs text-slate-400">{action.result.limitations}</p>
    <AiFeedbackForm key={action.id} action={action} onSaved={()=>{}}/>
  </div>}
 </details>;
}
