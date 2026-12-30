import {hostSchema, networkInputSchema, networkMethods, maxHarEntries, maxHosts, type NetworkInput} from "@appsec/shared";

function measure(value:unknown, max:number) {
  return typeof value === "number" && Number.isFinite(value) && value>=0 && value<=max ? Math.round(value) : null;
}

function hostname(value:unknown) {
  if(typeof value!=="string" || value.length>16384 || !/^https?:\/\//i.test(value) || value.includes("\\") || value !== value.trim() || /\s/.test(value) || value.includes(String.fromCharCode(0))) return null;
  try {
    const url=new URL(value);
    const host=url.hostname.replace(/\.$/,"");
    if(url.username || url.password || !hostSchema.safeParse(host).success) return null;
    return host;
  } catch { return null; }
}

export function importHar(text:string):NetworkInput {
  let log;
  try { log=JSON.parse(text)?.log; }
  catch { throw new Error("Cannot read JSON. Choose a valid HAR file."); }
  if(!Array.isArray(log?.entries) || !["1.1","1.2"].includes(log.version)) throw new Error("Expected HAR 1.1 or 1.2.");
  if(log.entries.length>maxHarEntries) throw new Error("Limit exceeded: 5,000 entries.");
  const hosts:string[]=[];
  const rows:NetworkInput["rows"]=[];
  let ignored=0;
  for(const entry of log.entries) {
    const host=hostname(entry?.request?.url);
    const method=entry?.request?.method;
    const status=entry?.response?.status;
    if(!host || typeof method!=="string" || !/^[A-Za-z]{1,20}$/.test(method) ||
      !Number.isInteger(status) || !(status===0 || (status>=100 && status<=599))){
      ignored++;
      continue;
    }
    let index=hosts.indexOf(host);
    if(index<0){
      if(hosts.length>=maxHosts) throw new Error("More than 200 hosts. Export a smaller recording.");
      index=hosts.push(host)-1;
    }
    const verb=networkMethods.find(value=>value===method.toUpperCase())??"OTHER";
    rows.push([index,verb,status,measure(entry.time,86400000),
      measure(entry.response.bodySize,10000000000)]);
  }
  if(!rows.length) throw new Error("No usable HTTP or HTTPS entries.");
  return networkInputSchema.parse({hosts,rows,primary:0,ignored});
}

export function summarizeNetwork(input:NetworkInput){
  const domains=input.hosts.map(host=>({host,count:0,errors:0,bytes:0,unknownBytes:0,ms:0,timed:0}));
  let clientErrors=0,serverErrors=0,noResponse=0;
  const requests=input.rows.map(([index,method,status,time,size],order)=>{
    const row=domains[index]!;
    row.count++;
    if(status>=400) row.errors++;
    if(status===0) noResponse++;
    if(status>=500) serverErrors++;
    else if(status>=400) clientErrors++;
    if(size===null) row.unknownBytes++;
    else row.bytes+=size;
    if(time!==null){row.ms+=time;row.timed++;}
    return {host:row.host,method,status,time,size,order};
  });
  const slowest=requests.filter(r=>r.time!==null).sort((a,b)=>b.time!-a.time!).slice(0,10);
  return {domains:domains.sort((a,b)=>b.count-a.count),requests,slowest,clientErrors,serverErrors,noResponse,
    total:requests.length,otherHosts:domains.length-1,bytes:domains.reduce((sum,d)=>sum+d.bytes,0)};
}

export function compareNetwork(before:NetworkInput,after:NetworkInput){
  const left=summarizeNetwork(before);
  const right=summarizeNetwork(after);
  const previous=new Map(left.domains.map(row=>[row.host,row]));
  const current=new Map(right.domains.map(row=>[row.host,row]));
  const changes=[...new Set([...current.keys(),...previous.keys()])].map(host=>{
    const from=previous.get(host);
    const to=current.get(host);
    return {host,from:from?.count??0,to:to?.count??0,errors:(to?.errors??0)-(from?.errors??0),
      state:!from?"New":!to?"Removed":"Shared"};
  });
  return {changes,requests:right.total-left.total,clientErrors:right.clientErrors-left.clientErrors,
    serverErrors:right.serverErrors-left.serverErrors,bytes:right.bytes-left.bytes,
    sizeIncomplete:[...left.domains,...right.domains].some(row=>row.unknownBytes>0)};
}
