import {useEffect,useMemo,useRef,useState} from "react";
import {Download,FileText} from "lucide-react";
import type {PdfCommentary,PdfContent,PdfOptions} from "@appsec/shared";
import {reportApi} from "../../lib/audit";
import {field,primary,secondary,ErrorNotice} from "../../components/ui";
import {downloadPdf,paginate,paint,type Sheet} from "./pdfLayout";

type Props={scanId:string;baseline?:string;comparable:boolean};
type Preview={doc:PdfContent;pages:Sheet[]};

export function PdfExport({scanId,baseline,comparable}:Props){
  const [open,setOpen]=useState(false);
  const [options,setOptions]=useState<PdfOptions>({
    kind:"executive",privacy:"anonymous",comparison:comparable,priorities:true,locations:false,
  });
  const [source,setSource]=useState<Preview>();
  const [summary,setSummary]=useState<PdfCommentary>();
  const [parts,setParts]=useState<string[]>([]);
  const draft=parts.filter(Boolean).join(" ");
  const [busy,setBusy]=useState(false);
  const inference=useRef<AbortController | undefined>(undefined);
  const preview=useMemo(()=>{
    if(!source || !summary || !draft.trim())return source;
    const edited=draft!==summary.sentences.map(item=>item.selected).join(" ");
    try{
      return {doc:source.doc,pages:paginate(source.doc,{text:draft,edited})};
    }catch{return undefined;}
  },[source,summary,draft]);
  const [index,setIndex]=useState(0);
  const [error,setError]=useState("");
  const [progress,setProgress]=useState<number>();
  const dialog=useRef<HTMLDialogElement>(null);
  const canvas=useRef<HTMLCanvasElement>(null);
  const job=useRef<AbortController | undefined>(undefined);
  const internal=options.privacy==="internal";
  const technical=options.kind==="technical";

  useEffect(()=>{
    if(!open)return;
    const modal=dialog.current!;
    modal.showModal();
    return ()=>{job.current?.abort();inference.current?.abort();modal.close();};
  },[open]);
  useEffect(()=>{
    if(!open)return;
    let active=true;
    void reportApi.pdf(scanId,options,baseline).then(doc=>{
      if(!active)return;
      if(doc.kind!==options.kind || doc.privacy!==options.privacy) throw new Error("Report mode mismatch");
      setSource({doc,pages:paginate(doc)});
    }).catch(()=>{if(active)setError("Cannot prepare the document. Refresh the scan or reduce the report size.");});
    return ()=>{active=false;};
  },[open,scanId,baseline,options]);
  useEffect(()=>{
    if(preview && canvas.current)paint(canvas.current,preview.doc,preview.pages,index);
  },[preview,index]);
  function update(patch:Partial<PdfOptions>){
    setError("");
    inference.current?.abort();
    setBusy(false);
    setSummary(undefined);
    setParts([]);
    setSource(undefined);
    setIndex(0);
    setOptions({...options,...patch});
  }
  function close(){
    job.current?.abort();
    setOpen(false);
    setProgress(undefined);
    update({privacy:"anonymous",locations:false});
  }
  function changeText(value:string[]){
    setParts(value);
    setIndex(0);
    setError("");
  }
  async function generate(){
    if(!source || busy || progress!==undefined)return;
    const controller=new AbortController();
    inference.current=controller;
    setBusy(true);
    setError("");
    try{
      const previous=summary?.sentences.map(item=>item.variants.indexOf(item.selected));
      const result=await reportApi.pdfSummary(scanId,options,baseline,previous,controller.signal);
      if(controller.signal.aborted)return;
      if(result.document.privacy!==options.privacy || result.document.kind!==options.kind)throw new Error("Report mode mismatch");
      setSource({doc:result.document,pages:paginate(result.document)});
      setSummary(result);
      changeText(result.sentences.map(item=>item.selected));
    }catch(reason){
      if(!controller.signal.aborted)setError(reason instanceof Error?reason.message:"Local summary unavailable.");
    }finally{
      if(!controller.signal.aborted)setBusy(false);
    }
  }
  async function save(){
    if(!preview || busy || progress!==undefined)return;
    const controller=new AbortController();
    job.current=controller;
    setProgress(0);
    setError("");
    try{
      await downloadPdf(preview.doc,preview.pages,controller.signal,n=>{
        if(!controller.signal.aborted)setProgress(n);
      });
    }catch{
      if(!controller.signal.aborted)setError("Could not encode the PDF. Try a smaller report or the executive summary.");
    }finally{
      if(!controller.signal.aborted)setProgress(undefined);
    }
  }
  return <>
    <button className={primary} onClick={()=>setOpen(true)}><FileText size={16}/>PDF report</button>
    {open && <dialog ref={dialog} onCancel={event=>{event.preventDefault();close();}}
      aria-labelledby="pdf-heading" className="fixed inset-0 m-auto max-h-[94dvh] w-[96vw] max-w-6xl overflow-auto rounded-2xl border border-slate-700 bg-slate-950 text-slate-100 backdrop:bg-black/80">
      <header className="flex items-center justify-between border-b border-slate-700 p-4">
        <h2 id="pdf-heading" className="text-lg font-semibold">PDF report</h2>
        <button className={secondary} onClick={close}>{progress===undefined?"Close":"Cancel export"}</button>
      </header>
      <div className="grid gap-5 p-4 md:grid-cols-[17rem_minmax(0,1fr)]">
        <div className="space-y-4">
          <fieldset disabled={progress!==undefined} className="space-y-4 text-sm">
            <label className="block">Audience
              <select className={field} value={options.kind} onChange={event=>update({
                kind:event.target.value==="technical"?"technical":"executive",locations:false,
              })}>
                <option value="executive">Executive summary · 1 page</option>
                <option value="technical">Technical report · All findings</option>
              </select>
            </label>
            <label className="block">Privacy
              <select className={field} value={options.privacy} onChange={event=>update({
                privacy:event.target.value==="internal"?"internal":"anonymous",locations:false,
              })}>
                <option value="anonymous">Anonymized · Portfolio</option>
                <option value="internal">Internal · Identifiable</option>
              </select>
            </label>
            <p className={internal?"text-sm text-amber-300":"text-sm text-teal-300"}>
              {internal?"May include asset names, revisions, package names and finding titles. Review before sharing.":
                "Private names, dates, links, paths, package identities, notes and raw evidence are omitted. Counts can still be distinctive."}
            </p>
            <label className="flex gap-2"><input type="checkbox" checked={options.comparison}
              disabled={!comparable} onChange={event=>update({comparison:event.target.checked})}/>
              Scan comparison and retest decisions</label>
            {!comparable && <p className="text-xs text-slate-400">No baseline for this scan.</p>}
            <label className="flex gap-2"><input type="checkbox" checked={options.priorities}
              onChange={event=>update({priorities:event.target.checked})}/>Top 3 Fix plan groups</label>
            {technical && internal && <label className="flex gap-2"><input type="checkbox" checked={options.locations}
              onChange={event=>update({locations:event.target.checked})}/>Include relative paths and lines</label>}
          </fieldset>
          {source && <fieldset disabled={busy || progress!==undefined} className="space-y-2 rounded-lg border border-slate-700 p-3 text-sm">
            <legend className="px-1 font-semibold text-teal-300">AI summary · optional</legend>
            <p className="text-xs text-slate-400">Local Ollama selects sentences from aggregate results. Each generation uses your token budget. Changing options clears the draft.</p>
            <button className={secondary+" w-full"} onClick={()=>void generate()}>
              {busy?"Generating…":summary?"Regenerate with Ollama":"Generate with Ollama"}
            </button>
            {summary && <>
              {internal ? <label className="block">Edit summary
                <textarea className={field} rows={6} maxLength={420} spellCheck={false} value={draft}
                  onChange={event=>changeText([event.target.value])}/>
              </label> : <>
                <p className="text-xs text-slate-300">Edit with approved wording to preserve anonymity.</p>
                {summary.sentences.map((item,i)=>{
                  return <label key={i} className="block">{["Overview","Scope","Next step"][i]}
                    <select className={field} value={parts[i]} onChange={event=>{
                      changeText(parts.map((part,index)=>index===i?event.target.value:part));
                    }}>
                      <option value="">Omit sentence</option>
                      {item.variants.map(value=><option key={value} value={value}>{value}</option>)}
                    </select>
                  </label>;
                })}
              </>}
              <p className="text-xs text-amber-300">Review before export. Regenerating replaces edits. Keep secrets out of the report.</p>
              <button className={secondary} onClick={()=>{setSummary(undefined);changeText([]);}}>Remove summary</button>
            </>}
          </fieldset>}
          {busy && <button className={secondary} onClick={()=>{inference.current?.abort();setBusy(false);}}>Cancel generation</button>}
          {source && !preview && <p role="alert">Shorten the summary to fit the report or remove it.</p>}
          <ErrorNotice message={error}/>
          <button className={primary+" w-full"} disabled={!preview || busy || progress!==undefined} onClick={()=>void save()}>
            <Download size={15}/>{progress===undefined?"Download PDF":`Rendering ${progress} / ${preview?.pages.length}`}
          </button>
          <p className="text-xs text-slate-400">Local A4 export with flattened pages. Only this PDF uses the selected privacy setting. JSON and Markdown exports are separate.</p>
        </div>
        <div className="min-w-0">
          {!preview ? !source && !error && <p role="status">Preparing preview…</p> : <>
            <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
              <button className={secondary} disabled={index===0} onClick={()=>setIndex(index-1)}>Previous</button>
              <span className="text-xs" aria-live="polite">Preview · {index+1} / {preview.pages.length}</span>
              <button className={secondary} disabled={index===preview.pages.length-1} onClick={()=>setIndex(index+1)}>Next</button>
            </div>
            <div className="max-h-[69vh] overflow-auto rounded-lg bg-slate-800 p-3">
              <canvas ref={canvas} aria-label={"Report preview page "+(index+1)} className="mx-auto block h-auto w-full max-w-[670px] shadow-lg"/>
            </div>
          </>}
        </div>
      </div>
    </dialog>}
  </>;
}
