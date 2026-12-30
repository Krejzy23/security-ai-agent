import type { PdfContent, PdfSection } from "@appsec/shared";
import {assemblePdf} from "./pdfFile";

type Block = { heading:string; top:number; label:string; lines:string[] };
export type Sheet=Block[];
type Measure=(text:string,bold:boolean)=>number;
const width=495;

function wrap(value:string,bold:boolean,measure:Measure) {
  const segments:string[]=[];
  let line="";
  for(const part of value.split(/\s+/u)){
    const candidate=line?line+" "+part:part;
    if(measure(candidate,bold)<=width){line=candidate;continue;}
    if(line) segments.push(line);
    line="";
    for(const char of part){
      if(measure(line+char,bold)>width){segments.push(line);line="";}
      line+=char;
    }
  }
  if(line)segments.push(line);
  return segments;
}

export function layoutPages(content:PdfContent,measure:Measure,summary?:{text:string;edited:boolean}):Sheet[]{
  const pages:Sheet[]=[[]];
  const brief=content.kind==="executive";
  let top=245;
  if(summary?.text.trim()){
    const lines=wrap(summary.text,false,measure);
    if(brief && lines.length>4)throw new Error("Summary too long");
    pages[0]!.push({
      heading:"",top,label:summary.edited?"Ollama summary · edited by author":"AI summary · local Ollama",
      lines,
    });
    top+=34+lines.length*14;
  }
  const spacing=brief && summary?28:34;
  function nextPage(){
    if(pages.length>=500 || brief) throw new Error("Page limit exceeded. Choose a smaller report.");
    pages.push([]);
    top=94;
  }
  for(const section of content.sections){
    const rows:PdfSection["rows"]=section.rows.length?section.rows:[{title:"No recorded entries",lines:[]}];
    let heading=section.heading;
    for(const row of rows){
      const title=brief?[row.title]:wrap(row.title,true,measure);
      const lines=brief?row.lines:row.lines.flatMap(value=>wrap(value,false,measure));
      const body=[...title.slice(1),...lines];
      let label=title[0]??"—";
      do {
        const height=()=> (heading?29:0)+spacing+body.length*14;
        if(top+height()>794 && !brief){
          if(top>94) nextPage();
          heading=section.heading+" · continued";
        }
        const available=Math.floor((794-top-(heading?29:0)-spacing)/14);
        if(available<0 || (brief && body.length>available)) throw new Error("Executive report overflow");
        const block={heading,top,label,lines:body.splice(0,available)};
        pages.at(-1)!.push(block);
        top+=(heading?29:0)+spacing+block.lines.length*14;
        heading="";
        label="Continued";
      }while(body.length);
    }
    top+=6;
  }
  return pages;
}

const ink="#112a3b", muted="#415b6e", accent="#056f67";
function context(canvas:HTMLCanvasElement) {
  canvas.width=1190;
  canvas.height=1684;
  const ctx=canvas.getContext("2d",{alpha:false});
  if(!ctx) throw new Error("Canvas unavailable.");
  ctx.scale(2,2);
  return ctx;
}
function font(size:number,bold=false){
  return (bold?"bold ":"")+size+"px Arial, sans-serif";
}
export function paginate(report:PdfContent,summary?:{text:string;edited:boolean}){
  const ctx=context(document.createElement("canvas"));
  return layoutPages(report,(text,bold)=>{
    ctx.font=font(bold?11:10,bold);
    return ctx.measureText(text).width;
  },summary);
}
export function paint(canvas:HTMLCanvasElement,doc:PdfContent,sheets:Sheet[],page:number){
  const ctx=context(canvas);
  function rect(x:number,y:number,w:number,h:number,color:string){
    ctx.fillStyle=color;
    ctx.fillRect(x,y,w,h);
  }
  function text(value:string,x:number,y:number,size:number,color=ink,bold=false,max=515){
    ctx.font=font(size,bold);
    ctx.fillStyle=color;
    // Keep headings on a single line without shrinking long identifiers.
    if(ctx.measureText(value).width>max){
      let end=value.length;
      while(end>0 && ctx.measureText(value.slice(0,end)+"…").width>max) end=Math.floor(end*0.9);
      value=value.slice(0,end)+"…";
    }
    ctx.fillText(value,x,y);
  }
  rect(0,0,595,842,"#ffffff");
  rect(0,0,595,6,"#21baaa");
  const executive=doc.kind==="executive";
  const privacy=doc.privacy==="anonymous"?"ANONYMIZED":"INTERNAL";
  rect(0,6,595,page?59:126,ink);
  text("APPSEC     /     SECURITY REVIEW",38,30,9,"#72e5d4",true);
  text(privacy,470,30,10,"#ffffff",true);
  text(executive?"Executive summary":"Technical report",38,page?52:65,page?15:25,"#ffffff",true);
  if(!page){
    text(doc.subject,38,91,15,"#ffffff",true);
    text(doc.context,38,111,10,"#c0d7df");
    doc.metrics.forEach(({label,value},index)=>{
      const x=38+index*132;
      rect(x,145,123,54,"#eef5f6");
      text(label.toUpperCase(),x+10,161,9,muted,true);
      text(String(value),x+10,189,22,index===1&&value>0?"#ab2637":ink,true);
    });
    text("Coverage: "+doc.coverage,38,221,11,accent,true,260);
    text("Gate: "+doc.gate,307,221,11,ink,true,250);
  }
  for(const block of sheets[page]!){
    let y=block.top;
    if(block.heading){
      text(block.heading.toUpperCase(),38,y+12,10,accent,true);
      rect(38,y+18,519,1,"#aac5ca");
      y+=29;
    }
    rect(38,y,3,14+block.lines.length*14,"#d4e4e6");
    text(block.label,50,y+11,11,ink,true,495);
    block.lines.forEach((value,i)=>text(value,50,y+28+14*i,10,muted,false,495));
  }
  rect(38,804,519,1,"#d4e4e6");
  text("APPSEC    /    "+privacy+"   ·   "+(executive?"EXECUTIVE":"TECHNICAL"),38,822,9,muted,true);
  text((page+1)+" / "+sheets.length,505,822,9,muted,true);
}

export async function downloadPdf(doc:PdfContent,pages:Sheet[],signal:AbortSignal,progress:(value:number)=>void){
  const canvas=document.createElement("canvas");
  const blob=await assemblePdf(pages.length,async index=>{
    signal.throwIfAborted();
    paint(canvas,doc,pages,index);
    const image=await new Promise<Blob>((resolve,reject)=>canvas.toBlob(
      data=>data?resolve(data):reject(new Error("Page encoding failed.")),"image/jpeg",0.95));
    progress(index+1);
    return new Uint8Array(await image.arrayBuffer());
  });
  signal.throwIfAborted();
  const url=URL.createObjectURL(blob);
  const link=document.createElement("a");
  link.href=url;
  link.download="appsec-"+doc.kind+"-"+doc.privacy+".pdf";
  link.click();
  setTimeout(()=>URL.revokeObjectURL(url),30000);
}
