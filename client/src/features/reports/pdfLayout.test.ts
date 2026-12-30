import {expect,it} from "vitest";
import type {PdfContent} from "@appsec/shared";
import {layoutPages} from "./pdfLayout";
import {assemblePdf} from "./pdfFile";

const sample:PdfContent={
  kind:"executive",privacy:"anonymous",subject:"Anonymous asset",context:"Review",coverage:"Partial",gate:"inconclusive",
  metrics:Array.from({length:4},()=>({label:"Count",value:0})),
  sections:[{heading:"Scope",rows:[{title:"Coverage",lines:["One","Two","Three","Four"]}]},
    {heading:"Actions",rows:Array.from({length:3},()=>({title:"Review",lines:["Next step"]}))},
    {heading:"Status",rows:[{title:"Summary",lines:["Locations"]}]},
    {heading:"Limits",rows:[{title:"Review",lines:["Scope","Partial"]}]}],
};
const measure=(text:string)=>Array.from(text).length*6;

it("keeps the executive page compact and handles identifiers across technical pages",()=>{
  expect(layoutPages(sample,measure)).toHaveLength(1);
  const items=Array.from({length:52},(_,i)=>({title:"Issue "+i,lines:["x".repeat(220),"Česká cesta č. "+i]}));
  const pages=layoutPages({...sample,kind:"technical",sections:[{heading:"Review",rows:items}]},measure);
  expect(pages.length).toBeGreaterThan(1);
  expect(pages.flat().map(row=>row.label)).toEqual(items.map(item=>item.title));
  for(const page of pages){
    expect(page.length).toBeGreaterThan(0);
    for(const row of page){
      expect(row.top+row.lines.length*14+(row.heading?29:0)+34).toBeLessThanOrEqual(794);
      expect(row.lines.every(text=>measure(text)<=495)).toBe(true);
    }
  }
  expect(pages.flat().at(-1)?.lines.at(-1)).toContain("51");
});

it("puts reviewed commentary first, wraps it and refuses to clip long edits",()=>{
  const text="Review findings and check the coverage. ".repeat(6).trim();
  for(const kind of ["executive","technical"] as const){
    const pages=layoutPages({...sample,kind},measure,{text,edited:true});
    expect(pages[0]?.[0]?.label).toMatch(/edited/);
    expect(pages[0]?.[0]?.lines.join(" ")).toBe(text);
    expect(pages[0]?.[1]?.heading).toBe("Scope");
    if(kind==="executive")expect(pages).toHaveLength(1);
  }
  expect(()=>layoutPages(sample,measure,{text:"W".repeat(420),edited:false})).toThrow();
});

it("generates A4 pages with byte-correct cross references and no private metadata",async()=>{
  const pdf=await assemblePdf(2,async()=>new Uint8Array([255,216,255,217]));
  const raw=new TextDecoder('latin1').decode(await pdf.arrayBuffer());
  expect(raw.startsWith('%PDF-1.4')).toBe(true);
  expect(raw).toContain('/Count 2');
  expect(raw).toContain('/MediaBox [0 0 595 842]');
  expect(raw).not.toMatch(/\/(?:Author|Title|URI|JavaScript|Info|Metadata|Launch)\b/);
  const start=Number(/startxref\s+(\d+)/.exec(raw)?.[1]);
  expect(raw.slice(start,start+4)).toBe('xref');
  const offsets=[...raw.matchAll(/^(\d{10}) 00000 n /gm)];
  expect(offsets.length).toBe(8);
  offsets.forEach((match,index)=>expect(raw.slice(Number(match[1])).startsWith((index+1)+' 0 obj')).toBe(true));
});
it("fails closed for missing pages, unsupported image encoding and oversized jobs", async()=>{
  for(const count of [0,1,501]) await expect(assemblePdf(count,async()=>new Uint8Array())).rejects.toThrow();
});
