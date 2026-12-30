import {useEffect,useState} from "react";
import type {DependencySnapshot,InventoryRef} from "@appsec/shared";
import {dependencyApi,type Project} from "../../lib/audit";
import {ErrorNotice,field,Panel,primary,secondary,formatDate} from "../../components/ui";
import {licenseStatus,compareDependencies} from "./licenseReview";

type Props={
  project:Project;
  onClose:()=>void;
  onOpen:(scanId:string,findingId:string)=>void;
  onScan:(projectId:string)=>void;
  onPlan:(projectId:string)=>void;
};

function useSnapshot(projectId:string,id:string){
  const [data,setData]=useState<DependencySnapshot>();
  const [failed,setFailed]=useState("");
  useEffect(()=>{
    if(!id) return;
    let active=true;
    void dependencyApi.snapshot(projectId,id).then(value=>{
      if(active){setData(value);setFailed("");}
    }).catch(()=>{if(active)setFailed(id);});
    return ()=>{active=false;};
  },[projectId,id]);
  return {data:data?.scanId===id?data:undefined,failed:failed===id && !!id};
}

export function Dependencies({project,onClose,onOpen,onPlan,onScan}:Props){
  const [history,setHistory]=useState<InventoryRef[]>();
  const [scan,setScan]=useState("");
  const [baseline,setBaseline]=useState("");
  const [query,setQuery]=useState("");
  const [filter,setFilter]=useState("");
  const [limit,setLimit]=useState(40);
  const [error,setError]=useState("");
  useEffect(()=>{
    let active=true;
    void dependencyApi.history(project.id).then(rows=>{
      if(!active)return;
      setHistory(rows);
      setScan(rows.find(row=>row.captured)?.scanId??"");
    }).catch(()=>{if(active)setError("Cannot load npm scan history.");});
    return ()=>{active=false;};
  },[project.id]);
  const {data,failed}=useSnapshot(project.id,scan);
  const earlier=useSnapshot(project.id,baseline);
  const snapshots=history?.filter(row=>row.captured)??[];
  const selected=snapshots.find(row=>row.scanId===scan);
  const previous=snapshots.filter(row=>selected && row.createdAt<selected.createdAt);
  const rows=data?.components??[];
  const term=query.trim().toLowerCase();
  const direct=rows.filter(row=>row.direct).length;
  const issues=rows.filter(row=>row.matches.length);
  const review=rows.filter(row=>licenseStatus(row)!=="Declared");
  const visible=rows.filter(row=>
    (row.name+" "+row.version+" "+row.licenses.join(" ")+" "+licenseStatus(row)).toLowerCase().includes(term) &&
    (!filter || (filter==="Direct" && row.direct) || (filter==="Transitive" && !row.direct) ||
      (filter==="Findings" && row.matches.length) || (filter==="Needs review" && licenseStatus(row)!=="Declared") ||
      filter===licenseStatus(row)));
  const changes=data && earlier.data?compareDependencies(rows,earlier.data.components):[];
  const option=(row:InventoryRef)=><option key={row.scanId} value={row.scanId}>{formatDate(row.createdAt)} · {row.branch??"local"} · {row.scanId.slice(0,8)}</option>;
  return <section id="asset-dependencies" className="scroll-mt-6">
    <Panel title={"Dependencies · "+project.name} description="npm lockfile · One component per package and version. Includes development dependencies."
      action={<button className={secondary} onClick={onClose}>Close</button>}>
      <ErrorNotice message={error}/>
      {!history && !error && <p>Loading dependency history…</p>}
      {history && !scan && <div className="space-y-3">
        <p>Run a new npm audit to capture the first dependency snapshot. Earlier scans cannot be reconstructed.</p>
        {project.approval!=="revoked" && <button className={primary} onClick={()=>onScan(project.id)}>Prepare scan</button>}
      </div>}
      {scan && <>
        <div className="flex flex-wrap items-end gap-3">
          <label className="min-w-0 flex-1 text-xs">Snapshot
            <select className={field} value={scan} onChange={event=>{setScan(event.target.value);setBaseline("");setLimit(40);}}>
              {snapshots.map(option)}
            </select>
          </label>
          <label className="min-w-0 flex-1 text-xs">Compare with
            <select className={field} value={baseline} onChange={event=>setBaseline(event.target.value)}>
              <option value="">No comparison</option>{previous.map(option)}
            </select>
          </label>
          <button className={secondary} onClick={()=>onPlan(project.id)}>Current fix plan →</button>
          <button className={primary} disabled={!data} onClick={()=>void dependencyApi.download(project.id,scan)
            .catch(()=>setError("Could not export this snapshot."))}>Export CycloneDX 1.6</button>
        </div>
        {selected && previous.some(row=>row.scanId===baseline && row.branch!==selected.branch) &&
          <p className="mt-2 text-sm text-amber-300">Different branches selected. Changes may reflect branch differences.</p>}
        {history?.some(row=>!row.captured) && <p className="mt-2 text-xs text-slate-400">Older runs without an inventory are excluded.</p>}
        {!data && <p>{failed?"Snapshot unavailable. Reopen Dependencies to refresh.":"Loading packages…"}</p>}
      </>}
      {data && <>
        <div className="my-4 grid grid-cols-2 gap-3 md:grid-cols-4">
          {Object.entries({"Components":rows.length,"Direct":direct,"License review":review.length,"With findings":issues.length}).map(([label,count])=>
            <div className="app-stat" key={label}><p className="app-kicker">{label}</p><p className="mt-2 text-2xl font-semibold">{count}</p></div>)}
        </div>
        <p className="text-xs text-slate-400">Declared licenses only. Missing licenses are unknown. Unsupported expressions, conflicting declarations and copyleft licenses need review. Export includes all listed components, including private names. Share with care.</p>
        {(data.omitted>0 || earlier.data?.omitted) ? <p className="text-amber-300">Incomplete inventory · {data.omitted} omitted now, {earlier.data?.omitted??0} in baseline.</p>:null}
        {baseline && (earlier.data?<details open className="my-3 rounded-lg border border-slate-700 p-3 text-sm">
          <summary className="cursor-pointer">Package changes · {changes.length}</summary>
          <div className="max-h-60 overflow-auto">{changes.map(change=><p className="break-all py-1" key={change.name}>
            <strong>{change.kind}</strong> · {change.name} · {change.from||"—"} → {change.to||"—"}
          </p>)}</div>
        </details>:<p>{earlier.failed?"Baseline unavailable":"Loading baseline…"}</p>)}
        <div className="my-4 flex flex-wrap items-center gap-3">
          <input className={field+" flex-1"} placeholder="Package, version or license" aria-label="Search dependencies" value={query} onChange={event=>{setQuery(event.target.value);setLimit(40);}}/>
          <select className={field+" sm:max-w-52"} aria-label="Filter dependencies" value={filter} onChange={event=>{setFilter(event.target.value);setLimit(40);}}>
            <option value="">All components</option>
            {["Direct","Transitive","Findings","Needs review","Copyleft","Conflict","Review","Unknown","Declared"].map(value=><option key={value}>{value}</option>)}
          </select>
          <span className="text-xs">{visible.length} matches</span>
        </div>
        <div className="max-h-[32rem] overflow-auto">
          <table className="w-full text-left text-sm">
            <thead><tr>{["Package","Version","Scope","License","npm findings"].map(label=><th key={label} className="p-2">{label}</th>)}</tr></thead>
            <tbody>{visible.slice(0,limit).map(row=><tr key={row.name+"@"+row.version} className="border-t border-slate-700">
              <td className="p-2 font-medium">{row.name}{row.instances>1 && " × "+row.instances}</td>
              <td className="p-2">{row.version}</td><td className="p-2">{row.direct?"Direct":"Transitive"}</td>
              <td className="p-2">{row.licenses.join(", ")} <span className={licenseStatus(row)==="Declared"?"text-teal-300":"text-amber-300"}>{licenseStatus(row)}</span></td>
              <td className="p-2">{row.matches.length?<details><summary className="cursor-pointer text-teal-300">{row.matches.length} findings</summary>
                {row.matches.map(m=><button key={m.id} className="block underline" onClick={()=>onOpen(scan,m.id)}>{m.severity} · {m.rule}</button>)}
              </details>:"—"}</td>
            </tr>)}</tbody>
          </table>
          {visible.length>limit && <button className={secondary} onClick={()=>setLimit(limit+40)}>Show more</button>}
        </div>
      </>}
    </Panel>
  </section>;
}
