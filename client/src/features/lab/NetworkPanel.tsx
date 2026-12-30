import {useEffect,useMemo,useRef,useState} from "react";
import {maxHarBytes,type NetworkInput,type NetworkRef} from "@appsec/shared";
import {networkApi,type Project} from "../../lib/audit";
import {ErrorNotice,field,Panel,primary,secondary,formatDate} from "../../components/ui";
import {compareNetwork,importHar,summarizeNetwork} from "./network";

const bytes=(value:number|null)=>value===null?"—":value.toLocaleString()+" B";
const delta=(value:number)=>(value>0?"+":"")+value.toLocaleString();
const table="w-full text-left text-xs";
const cell="px-3 py-2";
const row="border-t border-slate-700";
const hostCell=cell+" break-all font-mono";

export function NetworkPanel({projects}:{projects:Project[]}){
  const [selected,setSelected]=useState("");
  const project=projects.find(item=>item.id===selected)??projects[0];
  return <div className="space-y-4">
    <Panel title="Network" description="Review recorded browser traffic offline. No requests are replayed.">
      <label className="block text-xs">Approved asset
        <select className={field} disabled={!project} value={project?.id??""} onChange={event=>setSelected(event.target.value)}>
          {!project && <option value="">Register an approved asset first</option>}
          {projects.map(asset=><option key={asset.id} value={asset.id}>{asset.name}</option>)}
        </select>
      </label>
    </Panel>
    {project && <CaptureHistory key={project.id} projectId={project.id}/>}
  </div>;
}

function CaptureHistory({projectId}:{projectId:string}){
  const [history,setHistory]=useState<NetworkRef[]>([]);
  const [current,setCurrent]=useState<NetworkInput>();
  const [baseline,setBaseline]=useState<NetworkInput>();
  const [selected,setSelected]=useState("");
  const [base,setBase]=useState("");
  const [consent,setConsent]=useState(false);
  const [deleting,setDeleting]=useState(false);
  const [error,setError]=useState("");
  const [busy,setBusy]=useState(true);
  const pending=useRef(0);
  const preview=!!current && !selected;
  useEffect(()=>{
    let active=true;
    void networkApi.list(projectId).then(list=>{
      if(!active)return;
      setHistory(list);
      setBusy(false);
    }).catch(()=>{if(active){setBusy(false);setError("Could not load capture history.");}});
    return ()=>{active=false;pending.current++;};
  },[projectId]);

  async function perform(task:()=>Promise<void>){
    const revision=++pending.current;
    setBusy(true);
    setError("");
    setDeleting(false);
    setConsent(false);
    try{await task();}
    catch{if(revision===pending.current)setError("Operation failed. Check asset approval and refresh history.");}
    finally{if(revision===pending.current)setBusy(false);}
  }
  function reset(){
    setSelected("");
    setCurrent(undefined);
    setBase("");
    setBaseline(undefined);
    setDeleting(false);
    setConsent(false);
    setError("");
  }
  async function previewFile(file:File){
    reset();
    if(file.size>maxHarBytes){setError("File exceeds the 10 MiB limit.");return;}
    setBusy(true);
    const revision=++pending.current;
    try{
      const payload=importHar(await file.text());
      if(revision===pending.current)setCurrent(payload);
    }catch(err){
      if(revision===pending.current)setError(err instanceof Error && !(err instanceof SyntaxError) &&
        ["Limit exceeded: 5,000 entries.","More than 200 hosts. Export a smaller recording.","No usable HTTP or HTTPS entries.","Expected HAR 1.1 or 1.2."].includes(err.message)
        ?err.message:"Invalid HAR. Choose a smaller, valid HTTP recording.");
    }finally{if(revision===pending.current)setBusy(false);}
  }
  const option=(item:NetworkRef)=><option key={item.id} value={item.id}>{formatDate(item.createdAt)} · {item.primaryHost} · {item.requests} requests · {item.id.slice(0,6)}</option>;
  return <>
    <Panel title="Import HAR" description="Chrome DevTools → Network → Export HAR (sanitized). Up to 10 MiB, 5,000 entries and 200 hosts per file.">
      <div className="grid gap-4 md:grid-cols-2">
        <label className="min-w-0 text-xs">Preview in this browser
          <input type="file" accept=".har,.json" disabled={busy} className={field} onChange={event=>{
            const file=event.target.files?.[0];
            event.target.value="";
            if(file) void previewFile(file);
          }}/>
        </label>
        <label className="min-w-0 text-xs">Saved captures · {history.length} / 50
          <select className={field} disabled={busy} value={selected} onChange={event=>{
            const id=event.target.value;
            reset();
            if(id)void perform(async()=>{
              const metrics=await networkApi.get(projectId,id);
              setSelected(id);
              setCurrent(metrics);
            });
          }}>
            <option value="">{preview?"Unsaved preview":"Choose a capture"}</option>
            {history.map(option)}
          </select>
        </label>
      </div>
      {busy && <p role="status">Loading…</p>}
      <ErrorNotice message={error}/>
      {current && <div className="mt-4 space-y-3">
        <div className="grid gap-3 md:grid-cols-2">
          <label className="min-w-0 text-xs">Application host
            <select className={field} disabled={!preview || busy} value={current.primary} onChange={event=>{
              setConsent(false);
              setCurrent({...current,primary:Number(event.target.value)});
            }}>
              {current.hosts.map((host,i)=><option key={host} value={i}>{host}</option>)}
            </select>
          </label>
          <label className="min-w-0 text-xs">Baseline · compare against
            <select className={field} disabled={busy} value={base} onChange={event=>{
              const id=event.target.value;
              setBaseline(undefined);
              setBase("");
              if(id)void perform(async()=>{
                const data=await networkApi.get(projectId,id);
                setBase(id);
                setBaseline(data);
              });
            }}>
              <option value="">No comparison</option>
              {history.filter(item=>item.id!==selected).map(option)}
            </select>
          </label>
        </div>
        {current.ignored>0 && <p className="text-sm text-amber-300">{current.ignored} unsupported or invalid entries skipped. Results are partial.</p>}
        {preview && <label className="flex items-start gap-2 text-sm">
          <input type="checkbox" className="mt-1" checked={consent} disabled={busy} onChange={event=>setConsent(event.target.checked)}/>
          I may review this traffic and checked all hostnames below for sensitive values. Save hostnames, methods, status codes, times and sizes locally.
        </label>}
        <div className="flex flex-wrap gap-2">
          {preview && <button className={primary} disabled={busy||!consent||history.length>=50} onClick={()=>void perform(async()=>{
            const saved=await networkApi.save(projectId,current);
            setHistory(rows=>[saved,...rows]);
            setSelected(saved.id);
          })}>Save summary</button>}
          <button className={secondary} disabled={busy} onClick={reset}>Close preview</button>
          {selected && !deleting && <button className={secondary} disabled={busy} onClick={()=>setDeleting(true)}>Delete capture</button>}
          {deleting && <><button className={secondary} onClick={()=>setDeleting(false)}>Cancel</button>
            <button className={primary} onClick={()=>void perform(async()=>{
              await networkApi.remove(projectId,selected);
              setHistory(rows=>rows.filter(item=>item.id!==selected));
              reset();
            })}>Confirm deletion</button></>}
        </div>
      </div>}
    </Panel>
    {current && <NetworkDetails key={selected || "preview"} data={current} baseline={baseline}/>}
  </>;
}

function NetworkDetails({data,baseline}:{data:NetworkInput;baseline?:NetworkInput}){
  const [host,setHost]=useState("");
  const [filter,setFilter]=useState("");
  const [limit,setLimit]=useState(40);
  const info=useMemo(()=>summarizeNetwork(data),[data]);
  const diff=useMemo(()=>baseline && compareNetwork(baseline,data),[baseline,data]);
  const primaryHost=data.hosts[data.primary];
  const visible = info.requests.filter(item => {
    if (host && item.host !== host) return false;
    if (filter === "slow") return item.time !== null;
    if (filter === "none") return item.status === 0;
    return !filter || String(Math.floor(item.status / 100)) === filter;
  });
  if (filter === "slow") {
    visible.sort((a,b) => b.time! - a.time!);
    visible.splice(10);
  }
  return <>
    <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
      {Object.entries({"Requests":info.total,"Other hosts":info.otherHosts,"Client errors · 4xx":info.clientErrors,"Server errors · 5xx":info.serverErrors})
        .map(([label,count])=><div key={label} className="app-stat"><p className="app-kicker">{label}</p>
          <p className="mt-2 text-2xl font-semibold">{count}</p></div>)}
    </div>
    {diff && baseline && <Panel title="Capture comparison" description="Baseline → selected capture. Differences reflect the recorded session and user actions.">
      <p className="mb-3 text-sm">Requests {delta(diff.requests)} · 4xx {delta(diff.clientErrors)} · 5xx {delta(diff.serverErrors)} · Body bytes {diff.sizeIncomplete?"incomplete":delta(diff.bytes)}</p>
      {baseline.hosts[baseline.primary]!==primaryHost && <p className="text-amber-300">Application hosts differ between recordings.</p>}
      {(baseline.ignored>0 || data.ignored>0) && <p className="text-amber-300">Skipped entries in at least one recording.</p>}
      <div className="max-h-72 overflow-auto"><table className={table}>
        <thead><tr>{["Host","Change","Before","After","Δ errors"].map(label=><th className={cell} key={label}>{label}</th>)}</tr></thead>
        <tbody>{diff.changes.map(change=><tr key={change.host} className={row}>
          <td className={hostCell}>{change.host}</td>
          <td className={cell+(change.state==="New"?" text-amber-300":"")}>{change.state}</td>
          <td className={cell}>{change.from}</td><td className={cell}>{change.to}</td><td className={cell}>{delta(change.errors)}</td>
        </tr>)}</tbody>
      </table></div>
    </Panel>}
    <Panel title="Contacted hosts" description="Other hosts may belong to your organization. Includes HTTP(S) requests visible to the browser. No backend-only calls.">
      <div className="max-h-80 overflow-auto"><table className={table}>
        <thead><tr>{["Hostname","Requests","4xx / 5xx","Known body bytes","Avg time"].map(label=><th className={cell} key={label}>{label}</th>)}</tr></thead>
        <tbody>{info.domains.map(item=><tr key={item.host} className={row}>
          <td className={hostCell}><button className="underline" onClick={()=>{
            setHost(item.host);
            setFilter("");
            setLimit(40);
          }}>{item.host}</button><span className="ml-2 text-teal-300">{item.host===primaryHost?"App":"Other"}</span></td>
          <td className={cell}>{item.count}</td><td className={cell}>{item.errors}</td>
          <td className={cell}>{item.unknownBytes===item.count?"—":bytes(item.bytes)}{item.unknownBytes>0 && item.bytes>0?" (partial)":""}</td>
          <td className={cell}>{item.timed?Math.round(item.ms/item.timed)+" ms":"—"}</td>
        </tr>)}</tbody>
      </table></div>
    </Panel>
    <Panel title="Requests" description="Slowest lists the ten longest recorded calls. Unknown times and sizes are excluded from averages and totals.">
      <div className="mb-3 flex flex-wrap gap-3">
        <select className={field+" flex-1"} aria-label="Host" value={host} onChange={event=>{setHost(event.target.value);setLimit(40);}}>
          <option value="">All hosts</option>{data.hosts.map(value=><option key={value}>{value}</option>)}
        </select>
        <select className={field+" flex-1"} aria-label="Request filter" value={filter} onChange={event=>{setFilter(event.target.value);setLimit(40);}}>
          <option value="">All requests</option><option value="slow">Slowest 10</option>
          <option value="4">4xx</option><option value="5">5xx</option><option value="none">No response · {info.noResponse}</option>
        </select>
      </div>
      <div className="max-h-96 overflow-auto"><table className={table}>
        <thead><tr>{["#","Host","Method","Status","Duration","Response body"].map(label=><th key={label} className={cell}>{label}</th>)}</tr></thead>
        <tbody>{visible.slice(0,limit).map(item=><tr key={item.order} className={row}>
          <td className={cell}>{item.order+1}</td><td className={hostCell}>{item.host}</td><td className={cell}>{item.method}</td>
          <td className={cell+(item.status>=400?" text-amber-300":"")}>{item.status||"No response"}</td>
          <td className={cell}>{item.time===null?"—":item.time+" ms"}</td><td className={cell}>{bytes(item.size)}</td>
        </tr>)}</tbody>
      </table>
      {!visible.length && <p>No matching requests.</p>}
      {visible.length>limit && <button className={secondary} onClick={()=>setLimit(limit+40)}>Show more</button>}
      </div>
    </Panel>
  </>;
}
